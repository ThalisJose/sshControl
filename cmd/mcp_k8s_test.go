package cmd

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type fakeK8sRunner struct {
	calls   [][]string
	configs []string
	output  string
	err     error
}

func (f *fakeK8sRunner) Run(_ context.Context, kubeconfig, _ string, args []string) ([]byte, error) {
	f.calls = append(f.calls, append([]string{}, args...))
	f.configs = append(f.configs, kubeconfig)
	if f.err != nil {
		return nil, f.err
	}
	return []byte(f.output), nil
}

type fakeK8sAuditor struct {
	records []MCPK8sAuditRecord
	err     error
}

func (f *fakeK8sAuditor) AuditK8s(_ context.Context, rec MCPK8sAuditRecord) error {
	f.records = append(f.records, rec)
	return f.err
}

func testK8sService(runner *fakeK8sRunner, auditor *fakeK8sAuditor) *MCPK8sService {
	cfg := MCPK8sConfig{Contexts: []MCPK8sContextConfig{
		{
			Name: "lab", Kubeconfig: "/tmp/kubeconfig-ro.yaml",
			KubeconfigApproved: "/tmp/kubeconfig-aprovado.yaml",
			Namespaces: map[string]MCPK8sNamespacePolicy{
				"laboratorio": {Mode: MCPK8sModeReadwriteApproved},
				"producao":    {Mode: MCPK8sModeReadwriteApproved}, // teto readonly deve vencer
				"leitura":     {Mode: MCPK8sModeReadonly},
			},
		},
		{
			Name: "oculto", Kubeconfig: "/tmp/outro.yaml",
			Namespaces: map[string]MCPK8sNamespacePolicy{"x": {Mode: "modo-invalido"}},
		},
	}}
	svc := NewMCPK8sService(cfg, runner, auditor, filepath.Join(os.TempDir(), "aprovacao-inexistente.json"))
	return svc
}

func payloadMap(t *testing.T, payload any, err error) map[string]any {
	t.Helper()
	if err != nil {
		t.Fatalf("erro inesperado: %v", err)
	}
	m, ok := payload.(map[string]any)
	if !ok {
		t.Fatalf("payload não é mapa: %T", payload)
	}
	return m
}

func TestK8sListContextsSoNomes(t *testing.T) {
	svc := testK8sService(&fakeK8sRunner{}, &fakeK8sAuditor{})
	payload, err := svc.HandleK8sListContexts(context.Background(), map[string]any{})
	m := payloadMap(t, payload, err)
	encoded, _ := json.Marshal(m)
	for _, proibido := range []string{"kubeconfig", "/tmp", "token", "oculto", "https://"} {
		if strings.Contains(string(encoded), proibido) {
			t.Fatalf("list_contexts vazou %q: %s", proibido, encoded)
		}
	}
	if !strings.Contains(string(encoded), `"contexto":"lab"`) {
		t.Fatalf("contexto lab ausente: %s", encoded)
	}
	// producao aparece como readonly apesar da política pedir escrita.
	if !strings.Contains(string(encoded), `"modo":"readonly","namespace":"producao"`) {
		t.Fatalf("producao deveria estar readonly: %s", encoded)
	}
}

func TestK8sSemPoliticaNegadoSemChamarKubectl(t *testing.T) {
	runner := &fakeK8sRunner{output: "{}"}
	auditor := &fakeK8sAuditor{}
	svc := testK8sService(runner, auditor)
	for _, args := range []map[string]any{
		{"context": "lab", "namespace": "sem-politica", "resource": "pods"},
		{"context": "desconhecido", "namespace": "laboratorio", "resource": "pods"},
		{"context": "lab", "namespace": "laboratorio", "resource": "secrets"},
		{"context": "lab", "namespace": "laboratorio", "resource": "configmaps"},
		{"context": "lab", "namespace": "Laboratorio; rm -rf /", "resource": "pods"},
		{"context": "lab", "namespace": "laboratorio", "resource": "pods", "name": "a/b"},
		{"context": "lab", "namespace": "laboratorio", "resource": "pods", "name": "--all-namespaces"},
		{"context": "lab", "namespace": "laboratorio", "resource": "pods", "flag": "-A"},
	} {
		payload, err := svc.HandleK8sGet(context.Background(), args)
		m := payloadMap(t, payload, err)
		if m["erro"] == nil {
			t.Fatalf("esperava negação para %v, veio %v", args, m)
		}
	}
	if len(runner.calls) != 0 {
		t.Fatalf("kubectl não deveria ter sido chamado: %v", runner.calls)
	}
	for _, rec := range auditor.records {
		if rec.Decisao != "negado" {
			t.Fatalf("auditoria deveria registrar negado: %+v", rec)
		}
	}
}

func TestK8sGetSanitizaJSON(t *testing.T) {
	runner := &fakeK8sRunner{output: `{"kind":"Pod","metadata":{"name":"web","managedFields":[{"x":1}],
		"annotations":{"kubectl.kubernetes.io/last-applied-configuration":"{\"token\":\"abc\"}"}},
		"spec":{"containers":[{"name":"web","env":[
			{"name":"DB_PASSWORD","value":"senha-super-secreta"},
			{"name":"MODO","value":"debug"}]}]}}`}
	svc := testK8sService(runner, &fakeK8sAuditor{})
	payload, err := svc.HandleK8sGet(context.Background(), map[string]any{
		"context": "lab", "namespace": "laboratorio", "resource": "pod", "name": "web",
	})
	m := payloadMap(t, payload, err)
	saida := m["saida"].(string)
	for _, proibido := range []string{"senha-super-secreta", "managedFields", "last-applied"} {
		if strings.Contains(saida, proibido) {
			t.Fatalf("get vazou %q:\n%s", proibido, saida)
		}
	}
	if !strings.Contains(saida, "debug") {
		t.Fatalf("valor não sensível deveria ficar:\n%s", saida)
	}
	wantArgs := []string{"get", "pods", "web", "-n", "laboratorio", "-o", "json"}
	if fmt.Sprint(runner.calls[0]) != fmt.Sprint(wantArgs) {
		t.Fatalf("args do kubectl: %v != %v", runner.calls[0], wantArgs)
	}
	if runner.configs[0] != "/tmp/kubeconfig-ro.yaml" {
		t.Fatalf("deveria usar kubeconfig readonly: %s", runner.configs[0])
	}
}

func TestK8sLogsSanitizaETrunca(t *testing.T) {
	jwt := "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJzeXN0ZW0ifQ.assinatura123"
	runner := &fakeK8sRunner{output: "inicio token=" + jwt + " Authorization: Bearer abc.def.ghi\n" +
		strings.Repeat("linha de log comum\n", 5000)}
	svc := testK8sService(runner, &fakeK8sAuditor{})
	payload, err := svc.HandleK8sLogs(context.Background(), map[string]any{
		"context": "lab", "namespace": "leitura", "pod": "web-abc", "tail_lines": float64(50),
	})
	m := payloadMap(t, payload, err)
	saida := m["saida"].(string)
	if strings.Contains(saida, jwt) || strings.Contains(saida, "abc.def.ghi") {
		t.Fatalf("logs vazaram segredo:\n%.300s", saida)
	}
	if len(saida) > svc.MaxOutput+64 || !strings.Contains(saida, "[truncado pelo sc mcp]") {
		t.Fatalf("logs deveriam truncar em %d bytes, vieram %d", svc.MaxOutput, len(saida))
	}
	if got := fmt.Sprint(runner.calls[0]); !strings.Contains(got, "--tail=50") {
		t.Fatalf("tail não aplicado: %s", got)
	}
	// tail fora do intervalo é negado, não clampado em silêncio.
	payload, err = svc.HandleK8sLogs(context.Background(), map[string]any{
		"context": "lab", "namespace": "leitura", "pod": "web-abc", "tail_lines": float64(99999),
	})
	if payloadMap(t, payload, err)["erro"] == nil {
		t.Fatal("tail_lines gigante deveria ser negado")
	}
}

func TestK8sDescribeSanitizaEnv(t *testing.T) {
	runner := &fakeK8sRunner{output: "Name: web\nEnvironment:\n  API_KEY: chave-secreta-123\n  MODO: debug\n"}
	svc := testK8sService(runner, &fakeK8sAuditor{})
	payload, err := svc.HandleK8sDescribe(context.Background(), map[string]any{
		"context": "lab", "namespace": "leitura", "resource": "deployments", "name": "web",
	})
	saida := payloadMap(t, payload, err)["saida"].(string)
	if strings.Contains(saida, "chave-secreta-123") {
		t.Fatalf("describe vazou env sensível:\n%s", saida)
	}
}

func TestK8sErroDoKubectlNaoVazaServidorNemKubeconfig(t *testing.T) {
	runner := &fakeK8sRunner{err: &MCPK8sRunError{ExitCode: 1,
		Stderr: "Unable to connect to the server: dial tcp https://10.0.0.9:6443 (kubeconfig /tmp/kubeconfig-ro.yaml) token=abc123"}}
	svc := testK8sService(runner, &fakeK8sAuditor{})
	payload, err := svc.HandleK8sGet(context.Background(), map[string]any{
		"context": "lab", "namespace": "leitura", "resource": "pods",
	})
	msg := payloadMap(t, payload, err)["erro"].(string)
	for _, proibido := range []string{"10.0.0.9", "kubeconfig-ro", "abc123", "https://"} {
		if strings.Contains(msg, proibido) {
			t.Fatalf("erro vazou %q: %s", proibido, msg)
		}
	}
}

func writeApproval(t *testing.T, svc *MCPK8sService, approval map[string]any) {
	t.Helper()
	data, err := json.Marshal(approval)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(svc.ApprovalPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestK8sApprovedActionUsoUnico(t *testing.T) {
	runner := &fakeK8sRunner{output: "deployment.apps/web scaled"}
	auditor := &fakeK8sAuditor{}
	svc := testK8sService(runner, auditor)
	svc.ApprovalPath = filepath.Join(t.TempDir(), "approval.json")
	args := map[string]any{
		"context": "lab", "namespace": "laboratorio", "action": "scale",
		"name": "web", "replicas": float64(3),
	}
	// Sem aprovação: negado, kubectl intocado.
	payload, err := svc.HandleK8sApprovedAction(context.Background(), args)
	if payloadMap(t, payload, err)["erro"] == nil || len(runner.calls) != 0 {
		t.Fatal("sem aprovação deveria negar sem executar")
	}
	// Aprovação divergente (réplicas diferentes): negado e NÃO consumida.
	writeApproval(t, svc, map[string]any{
		"tool": "k8s_approved_action", "context": "lab", "namespace": "laboratorio",
		"action": "scale", "name": "web", "replicas": 5,
		"expires": time.Now().Add(5 * time.Minute).Unix(), "approved_by": "thalis",
	})
	payload, err = svc.HandleK8sApprovedAction(context.Background(), args)
	if payloadMap(t, payload, err)["erro"] == nil {
		t.Fatal("aprovação divergente deveria negar")
	}
	if _, err := os.Stat(svc.ApprovalPath); err != nil {
		t.Fatal("aprovação divergente não deveria ser consumida")
	}
	// Aprovação exata: executa com kubeconfig aprovado e consome.
	writeApproval(t, svc, map[string]any{
		"tool": "k8s_approved_action", "context": "lab", "namespace": "laboratorio",
		"action": "scale", "name": "web", "replicas": 3,
		"expires": time.Now().Add(5 * time.Minute).Unix(), "approved_by": "thalis",
	})
	payload, err = svc.HandleK8sApprovedAction(context.Background(), args)
	m := payloadMap(t, payload, err)
	if m["erro"] != nil || m["aprovado_por"] != "thalis" {
		t.Fatalf("ação aprovada falhou: %v", m)
	}
	if runner.configs[len(runner.configs)-1] != "/tmp/kubeconfig-aprovado.yaml" {
		t.Fatalf("deveria usar kubeconfig aprovado: %v", runner.configs)
	}
	if _, err := os.Stat(svc.ApprovalPath); !os.IsNotExist(err) {
		t.Fatal("aprovação deveria ter sido consumida")
	}
	// Segunda chamada com a mesma aprovação: negado (uso único).
	payload, err = svc.HandleK8sApprovedAction(context.Background(), args)
	if payloadMap(t, payload, err)["erro"] == nil {
		t.Fatal("aprovação reutilizada deveria negar")
	}
	last := auditor.records[len(auditor.records)-2]
	if last.Decisao != "aprovado por thalis" {
		t.Fatalf("auditoria da ação aprovada: %+v", last)
	}
}

func TestK8sApprovedActionNegacoes(t *testing.T) {
	runner := &fakeK8sRunner{output: "ok"}
	svc := testK8sService(runner, &fakeK8sAuditor{})
	svc.ApprovalPath = filepath.Join(t.TempDir(), "approval.json")
	casos := []map[string]any{
		// produção: readonly mesmo com política de escrita
		{"context": "lab", "namespace": "producao", "action": "rollout-restart", "name": "web"},
		// namespace readonly
		{"context": "lab", "namespace": "leitura", "action": "rollout-restart", "name": "web"},
		// ação fora da allowlist
		{"context": "lab", "namespace": "laboratorio", "action": "delete", "name": "web"},
		// scale sem réplicas / fora do intervalo
		{"context": "lab", "namespace": "laboratorio", "action": "scale", "name": "web"},
		{"context": "lab", "namespace": "laboratorio", "action": "scale", "name": "web", "replicas": float64(0)},
		{"context": "lab", "namespace": "laboratorio", "action": "scale", "name": "web", "replicas": float64(999)},
	}
	for _, args := range casos {
		payload, err := svc.HandleK8sApprovedAction(context.Background(), args)
		if payloadMap(t, payload, err)["erro"] == nil {
			t.Fatalf("esperava negação: %v", args)
		}
	}
	if len(runner.calls) != 0 {
		t.Fatalf("nenhuma negação deveria executar kubectl: %v", runner.calls)
	}
	// Aprovação expirada é removida e negada.
	writeApproval(t, svc, map[string]any{
		"context": "lab", "namespace": "laboratorio", "action": "rollout-restart",
		"name": "web", "expires": time.Now().Add(-time.Minute).Unix(), "approved_by": "thalis",
	})
	payload, err := svc.HandleK8sApprovedAction(context.Background(), map[string]any{
		"context": "lab", "namespace": "laboratorio", "action": "rollout-restart", "name": "web",
	})
	if payloadMap(t, payload, err)["erro"] == nil {
		t.Fatal("aprovação expirada deveria negar")
	}
	if _, err := os.Stat(svc.ApprovalPath); !os.IsNotExist(err) {
		t.Fatal("aprovação expirada deveria ser removida")
	}
}

func TestK8sAuditoriaJSONLEncadeada(t *testing.T) {
	dir := t.TempDir()
	auditor := &MCPK8sJSONLAuditor{Path: filepath.Join(dir, "audit.log"), Task: "teste", LLM: "agent-teste"}
	svc := testK8sService(&fakeK8sRunner{output: "{}"}, nil)
	svc.Auditor = auditor
	for i := 0; i < 2; i++ {
		if _, err := svc.HandleK8sGet(context.Background(), map[string]any{
			"context": "lab", "namespace": "leitura", "resource": "pods",
		}); err != nil {
			t.Fatal(err)
		}
	}
	data, err := os.ReadFile(auditor.Path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "kubeconfig") || strings.Contains(string(data), "eyJ") {
		t.Fatalf("auditoria vazou segredo:\n%s", data)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 2 {
		t.Fatalf("esperava 2 registros, vieram %d", len(lines))
	}
	prev := "GENESIS"
	for _, line := range lines {
		var rec MCPK8sAuditRecord
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatal(err)
		}
		if rec.PrevHash != prev {
			t.Fatalf("cadeia quebrada: prev_hash %s != %s", rec.PrevHash, prev)
		}
		hash, err := MCPK8sAuditHash(rec)
		if err != nil || hash != rec.Hash {
			t.Fatalf("hash não confere: %s != %s (%v)", hash, rec.Hash, err)
		}
		if rec.Task != "teste" || rec.LLM != "agent-teste" || rec.Ferramenta != "k8s_get" {
			t.Fatalf("registro incompleto: %+v", rec)
		}
		prev = rec.Hash
	}
	info, err := os.Stat(auditor.Path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("auditoria deveria ser 0600: %v %v", info, err)
	}
}

func TestK8sFalhaDeAuditoriaRetemResposta(t *testing.T) {
	svc := testK8sService(&fakeK8sRunner{output: "{}"}, &fakeK8sAuditor{err: fmt.Errorf("disco cheio")})
	if _, err := svc.HandleK8sGet(context.Background(), map[string]any{
		"context": "lab", "namespace": "leitura", "resource": "pods",
	}); err == nil {
		t.Fatal("sem auditoria, a resposta deveria ser retida (fail closed)")
	}
}

func TestK8sConfigLoadEValidacao(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "mcp-k8s.yaml")
	err := os.WriteFile(good, []byte(`
contexts:
  - name: lab
    kubeconfig: ~/.sshControl/kubeconfig-lab.yaml
    namespaces:
      laboratorio: {mode: readwrite-approved}
      producao: {mode: readonly}
`), 0o600)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadMCPK8sConfig(good)
	if err != nil {
		t.Fatal(err)
	}
	if strings.HasPrefix(cfg.Contexts[0].Kubeconfig, "~") {
		t.Fatalf("kubeconfig deveria expandir ~: %s", cfg.Contexts[0].Kubeconfig)
	}
	for nome, conteudo := range map[string]string{
		"chave desconhecida": "contexts:\n  - name: lab\n    kubeconfig: /tmp/k.yaml\n    servidor: https://x\n    namespaces: {a: {mode: readonly}}\n",
		"modo inválido":      "contexts:\n  - name: lab\n    kubeconfig: /tmp/k.yaml\n    namespaces: {a: {mode: admin}}\n",
		"sem kubeconfig":     "contexts:\n  - name: lab\n    namespaces: {a: {mode: readonly}}\n",
		"duplicado":          "contexts:\n  - {name: lab, kubeconfig: /tmp/k.yaml, namespaces: {a: {mode: readonly}}}\n  - {name: lab, kubeconfig: /tmp/k.yaml, namespaces: {a: {mode: readonly}}}\n",
	} {
		path := filepath.Join(dir, "ruim.yaml")
		if err := os.WriteFile(path, []byte(conteudo), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadMCPK8sConfig(path); err == nil {
			t.Fatalf("config %q deveria falhar", nome)
		}
	}
}

type fakeRegistrar struct{ names []string }

func (f *fakeRegistrar) RegisterMCPTool(name, _ string, _ map[string]any, _ MCPK8sHandler) {
	f.names = append(f.names, name)
}

func TestK8sRegistroDasFerramentas(t *testing.T) {
	svc := testK8sService(&fakeK8sRunner{}, &fakeK8sAuditor{})
	registrar := &fakeRegistrar{}
	RegisterMCPK8sTools(registrar, svc)
	want := []string{"k8s_list_contexts", "k8s_get", "k8s_logs", "k8s_describe", "k8s_approved_action"}
	if fmt.Sprint(registrar.names) != fmt.Sprint(want) {
		t.Fatalf("ferramentas registradas: %v != %v", registrar.names, want)
	}
	for _, tool := range MCPK8sTools(svc) {
		if tool.Handler == nil || tool.Description == "" || tool.InputSchema["type"] != "object" {
			t.Fatalf("definição incompleta: %+v", tool)
		}
	}
}

func TestK8sRunnerSemShell(t *testing.T) {
	dir := t.TempDir()
	script := filepath.Join(dir, "kubectl-falso")
	// Imprime cada argumento em sua linha: prova que nada passa por shell.
	if err := os.WriteFile(script, []byte("#!/bin/sh\nfor a in \"$@\"; do echo \"arg:$a\"; done\necho \"KUBECONFIG=[$KUBECONFIG]\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KUBECONFIG", "/tmp/pessoal.yaml")
	runner := &MCPK8sKubectlRunner{KubectlPath: script, Timeout: 5 * time.Second}
	out, err := runner.Run(context.Background(), "/tmp/dedicado.yaml", "lab",
		[]string{"get", "pods", "-n", "laboratorio"})
	if err != nil {
		t.Fatal(err)
	}
	text := string(out)
	for _, want := range []string{"arg:--kubeconfig=/tmp/dedicado.yaml", "arg:--context=lab", "arg:get", "KUBECONFIG=[]"} {
		if !strings.Contains(text, want) {
			t.Fatalf("saída do runner sem %q:\n%s", want, text)
		}
	}
}
