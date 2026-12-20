#!/bin/bash
# Teste completo sc-mcp RBAC num Mac com Docker Desktop (ou OrbStack/colima) + kind + kubectl.
# Uso:  brew install kind kubectl   # se ainda nao tiver
#       bash testar-no-mac.sh
# Saida esperada (resumo): cluster kind "sc-mcp-lab" sobe, pod teste fica Running,
# can-i: get/list pods, pods/log, services, events, deployments = yes;
#        get/list secrets, delete pods, pods/exec, pods/portforward, create pods = no;
# com token real: get pods e logs funcionam; secrets/delete/exec/port-forward = Forbidden (assert).
# SA aprovada: patch deployments e update deployments/scale = yes; delete/secrets/exec = no.
# Qualquer assert falho sai com codigo != 0; o token nunca e impresso.
set -euo pipefail
umask 077  # kubeconfig temporario nasce 0600
cd "$(dirname "$0")"
CLUSTER=sc-mcp-lab
cleanup() { kind delete cluster --name "$CLUSTER" >/dev/null 2>&1 || true; rm -f /tmp/kubeconfig-sa.yaml; }
trap cleanup EXIT

kind create cluster --name "$CLUSTER" --image kindest/node:v1.34.0 --wait 120s
kubectl apply -f rbac.yaml
kubectl apply -f approved-actions.yaml  # opcional no uso real; aqui prova a matriz dele tambem
# pod sem hostNetwork (no Mac o CNI do kind funciona normalmente)
kubectl -n laboratorio run teste --image=busybox:1.36 --restart=Never -- sh -c 'echo ola-do-pod-teste; sleep 3600'
kubectl -n laboratorio wait --for=condition=Ready pod/teste --timeout=120s
kubectl -n laboratorio get pods

SA=system:serviceaccount:laboratorio:sc-mcp-readonly
echo "--- can-i como $SA ---"
for spec in "get pods" "list pods" "get pods --subresource=log" "get services" "list events" \
            "get deployments.apps" "get secrets" "list secrets" "delete pods" \
            "create pods --subresource=exec" "create pods --subresource=portforward" "create pods" \
            "get configmaps" "patch deployments.apps" "update deployments.apps --subresource=scale"; do
  printf '%-45s -> ' "$spec"; kubectl auth can-i $spec -n laboratorio --as="$SA" || true
done


echo "--- can-i como SA aprovada (escrita minima) ---"
SA_APROVADA=system:serviceaccount:laboratorio:sc-mcp-approved
for spec in "patch deployments.apps" "update deployments.apps --subresource=scale" \
            "delete pods" "get secrets" "create pods --subresource=exec" "delete deployments.apps"; do
  printf '%-45s -> ' "$spec"; kubectl auth can-i $spec -n laboratorio --as="$SA_APROVADA" || true
done

echo "--- token real (valor nunca impresso) ---"
TOKEN=$(kubectl -n laboratorio create token sc-mcp-readonly --duration=10m)
SERVER=$(kubectl config view --minify -o jsonpath='{.clusters[0].cluster.server}')
CA=$(kubectl config view --raw --minify -o jsonpath='{.clusters[0].cluster.certificate-authority-data}')
cat > /tmp/kubeconfig-sa.yaml <<EOF
apiVersion: v1
kind: Config
clusters: [{name: lab, cluster: {server: $SERVER, certificate-authority-data: $CA}}]
users: [{name: sa, user: {token: $TOKEN}}]
contexts: [{name: lab, context: {cluster: lab, user: sa, namespace: laboratorio}}]
current-context: lab
EOF
chmod 600 /tmp/kubeconfig-sa.yaml; unset TOKEN
export KUBECONFIG=/tmp/kubeconfig-sa.yaml
espera_forbidden() {
  local descricao="$1"; shift
  if saida="$("$@" 2>&1)"; then
    echo "FALHOU: $descricao deveria ser Forbidden, mas passou:"; echo "$saida"; exit 1
  fi
  case "$saida" in
    *Forbidden*) echo "ok (Forbidden): $descricao" ;;
    *) echo "FALHOU: $descricao falhou sem ser Forbidden:"; echo "$saida"; exit 1 ;;
  esac
}
kubectl auth whoami
kubectl get pods                       # esperado: lista o pod teste
kubectl logs teste | grep -q ola-do-pod-teste && echo "ok: logs do pod teste"
espera_forbidden "get secrets"    kubectl get secrets
espera_forbidden "delete pod"     kubectl delete pod teste
espera_forbidden "exec"           kubectl exec teste -- echo oi
espera_forbidden "port-forward"   kubectl port-forward pod/teste 18080:80
unset KUBECONFIG
echo "OK - RBAC readonly provado com pod rodando; cleanup automatico ao sair (kind delete cluster --name $CLUSTER)"
