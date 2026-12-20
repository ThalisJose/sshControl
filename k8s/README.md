# Kubernetes no `sc mcp`

Camada Kubernetes do servidor MCP (`sc mcp`, STDIO): o agente de IA lê o
cluster por ferramentas fechadas, sem nunca ver endereço do servidor,
usuário ou token. Código em `cmd/mcp_k8s.go`; este diretório guarda os
manifestos e o teste de RBAC.

## Ferramentas

| Ferramenta | O que faz | Limites |
|---|---|---|
| `k8s_list_contexts` | Lista contextos visíveis | Só nomes: contexto, namespaces permitidos e modo |
| `k8s_get` | `get` de pods/services/events/deployments (lista ou um nome) | JSON sanitizado (sem managedFields, sem valor de env sensível) e truncado em 32 KiB |
| `k8s_logs` | Fim do log de um pod | Máx. 1000 linhas, sanitizado (JWT/Bearer/`token=`/senha viram `[omitido]`) e truncado |
| `k8s_describe` | `describe` de um recurso da allowlist | Sanitizado e truncado |
| `k8s_approved_action` | `rollout-restart` ou `scale` (1–20 réplicas) em deployment | Só com aprovação humana fora do canal, uso único; nunca em produção |

Não existem ferramentas de secrets, configmaps, exec, port-forward,
apply ou delete — nem como opção escondida. Recurso, namespace, nome e
container são validados por regex/allowlist, argumento desconhecido é
negado, e o `kubectl` roda sem shell, com argumentos estruturados.

## As três trancas

1. **Política** (`~/.sshControl/mcp-k8s.yaml`, ver `mcp-k8s.example.yaml`):
   por contexto/namespace, `readonly` ou `readwrite-approved`. Sem
   política = negado e invisível para o agente. Namespace chamado
   `producao`/`production`/`prod` é **sempre readonly**, mesmo se o
   arquivo pedir escrita.
2. **RBAC** (`rbac.yaml`): ServiceAccount readonly por namespace —
   get/list/watch de pods, pods/log, services, events e deployments.
   Sem secrets, sem exec, sem port-forward, sem nenhum verbo de escrita.
   Mesmo um bug na política esbarra no apiserver.
3. **Aprovação fora do canal** (só para escrita): arquivo JSON 0600 que o
   humano escreve fora da conversa com o agente, válido por minutos e
   consumido uma única vez (rename atômico antes de executar). A escrita
   usa outra ServiceAccount, com kubeconfig separado
   (`approved-actions.yaml`, opcional): patch em deployments e update em
   deployments/scale, nada além disso.

O token nunca é lido pelo processo do `sc mcp`: só o caminho do
kubeconfig dedicado é passado ao `kubectl`, e nem caminho, nem endereço
do servidor, nem token aparecem em resposta, erro ou auditoria.

## Passo a passo (por cluster/namespace)

```bash
# 1. RBAC readonly (troque "laboratorio" pelo namespace real em rbac.yaml)
kubectl apply -f k8s/rbac.yaml

# 2. Token de validade curta da ServiceAccount (valor não vai para log)
TOKEN=$(kubectl -n laboratorio create token sc-mcp-readonly --duration=24h)
SERVER=$(kubectl config view --minify -o jsonpath='{.clusters[0].cluster.server}')
CA=$(kubectl config view --raw --minify -o jsonpath='{.clusters[0].cluster.certificate-authority-data}')
cat > ~/.sshControl/kubeconfig-lab-readonly.yaml <<EOF
apiVersion: v1
kind: Config
clusters: [{name: lab, cluster: {server: $SERVER, certificate-authority-data: $CA}}]
users: [{name: sa, user: {token: $TOKEN}}]
contexts: [{name: lab, context: {cluster: lab, user: sa, namespace: laboratorio}}]
current-context: lab
EOF
chmod 600 ~/.sshControl/kubeconfig-lab-readonly.yaml
unset TOKEN

# 3. Política (a partir do exemplo) e conferência
cp k8s/mcp-k8s.example.yaml ~/.sshControl/mcp-k8s.yaml
chmod 600 ~/.sshControl/mcp-k8s.yaml
```

Token expira: renove repetindo o passo 2 (ou emita com a validade que a
sua operação aceita). Para ações aprovadas, repita com
`approved-actions.yaml` + `sc-mcp-approved` e aponte
`kubeconfig_approved` na política.

### Aprovar uma escrita (fora do canal)

O humano — nunca o agente — escreve `~/.sshControl/mcp-approval.json`
(0600) com a ação exata e validade curta, por exemplo:

```json
{"tool":"k8s_approved_action","context":"lab","namespace":"laboratorio",
 "action":"scale","name":"web","replicas":3,
 "expires":1766000000,"approved_by":"thalis"}
```

`expires` é epoch em segundos. Casamento é exato (contexto, namespace,
ação, nome e réplicas): divergente não consome a aprovação; expirada é
removida; consumida não serve de novo.

## Auditoria

Toda chamada — permitida, negada ou aprovada — grava um registro JSONL
encadeado por hash em `~/.sshControl/mcp-audit.log` (0600), no mesmo
formato das demais ferramentas do `sc mcp`: `ts`, `origem`
(processo/usuário/máquina/IP local), `task`, `llm`, `ferramenta`, `alvo`
(só contexto/namespace/recurso/nome/modo), `acao`, `decisao`
(`permitido`/`negado`/`aprovado por <nome>`), `exit_code`, `duracao_ms`,
`prev_hash` e `hash = sha256(prev_hash + JSON canônico sem o hash)`,
começando em `GENESIS`. Se a auditoria falhar, a resposta é retida
(fail closed). Variáveis: `SC_MCP_K8S_CONFIG`, `SC_MCP_AUDIT_LOG`,
`SC_MCP_APPROVAL_FILE`, `SC_MCP_TASK`, `SC_MCP_LLM`.

## O que já foi provado — e o que não foi

- **Provado (2026-12-20)**: control plane k3s real (v1.34.1+k3s1) **sem
  agent** — sem node/kubelet, pod fica `Pending`. Nesse ambiente o
  `rbac.yaml` foi aplicado e a matriz foi provada com
  `kubectl auth can-i` **e com token real** da ServiceAccount:
  get/list pods, pods/log, services, events, deployments = sim;
  secrets, delete, create, exec, port-forward e outro namespace = não
  (`Forbidden` com token). Token nunca impresso nem salvo.
- **Não provado neste ambiente**: Kind não sobe aqui (kernel sem bridge/
  nftables utilizáveis e sem controllers de cgroup delegados), então pod
  `Running` e logs reais ainda não foram exercitados de ponta a ponta.
  Para isso, num Mac com Docker Desktop/OrbStack/colima:

  ```bash
  brew install kind kubectl   # se ainda não tiver
  bash k8s/testar-no-mac.sh
  ```

  O script sobe um Kind descartável, aplica os dois RBACs, espera o pod
  ficar Ready, confere a matriz `can-i` das duas ServiceAccounts e, com
  token real, exige get/logs funcionando e secrets/delete/exec/
  port-forward `Forbidden` (assert; qualquer falha sai com código ≠ 0).
  Cleanup automático ao sair.

## Para quem for revisar

Olhe nesta ordem:

1. `cmd/mcp_k8s.go` — `policy()`/`effectiveK8sMode()` (sem política =
   negado, produção readonly), `parseTarget()` (allowlist + regex) e
   `consumeApproval()` (casamento exato, uso único, 0600).
2. `k8s/rbac.yaml` e `k8s/approved-actions.yaml` — verbos/recursos são a
   fronteira real; qualquer verbo novo aqui é decisão de segurança.
3. `sanitizeK8sText`/`sanitizeK8sJSONValue` — o que pode vazar por log,
   describe, env e mensagem de erro do kubectl.
4. `cmd/mcp_k8s_test.go` — negações sem chamar kubectl, sanitização,
   aprovação de uso único, cadeia de auditoria.

Limites conhecidos: a sanitização é por padrões conhecidos (JWT, Bearer,
`chave=valor` sensível, URL com credencial, chave privada) — log que
imprime segredo em formato livre continua sendo risco do workload, por
isso o RBAC não lê secrets e a saída é truncada. A auditoria pressupõe um
único processo escritor (o servidor `sc mcp`). O `kubectl` precisa estar
no PATH da máquina do operador.
