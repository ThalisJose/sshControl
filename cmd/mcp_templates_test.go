package cmd

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/alexeiev/sshControl/config"
)

func escreverAprovacaoTemplate(t *testing.T, path string, conteudo map[string]any) {
	t.Helper()
	conteudo["expires"] = time.Now().Add(5 * time.Minute).Unix()
	conteudo["approved_by"] = "thalis"
	raw, _ := json.Marshal(conteudo)
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestTemplatesListSemComandoInterno(t *testing.T) {
	t.Parallel()
	server, _ := novoServidorMCPTeste(t)
	payload, isError := chamarFerramenta(t, server, "list_templates", map[string]any{})
	if isError {
		t.Fatalf("list_templates falhou: %v", payload)
	}
	raw, _ := json.Marshal(payload)
	for _, proibido := range []string{"journalctl", "systemctl", "kubectl", "10.0.0.", "kubeconfig"} {
		if strings.Contains(string(raw), proibido) {
			t.Fatalf("list_templates vazou %q: %s", proibido, raw)
		}
	}
	templates := payload["templates"].([]map[string]any)
	if len(templates) != len(MCPTemplates()) {
		t.Fatalf("catálogo incompleto: %d", len(templates))
	}
	payload, _ = chamarFerramenta(t, server, "list_templates", map[string]any{"alvo": "k8s", "categoria": "analise"})
	if got := len(payload["templates"].([]map[string]any)); got != 2 {
		t.Fatalf("filtro k8s/analise deveria dar 2, deu %d", got)
	}
}

func TestTemplateSSHPermitidoENegadoPorNivel(t *testing.T) {
	t.Parallel()
	server, comandos := novoServidorMCPTeste(t)

	// Produção (readonly) roda análise nível 1 e logs nível 2.
	for _, template := range []string{"saude-host", "logs-recentes"} {
		payload, isError := chamarFerramenta(t, server, "run_template",
			map[string]any{"template": template, "host": "db1"})
		if isError {
			t.Fatalf("%s em producao deveria passar: %v", template, payload)
		}
		if strings.Contains(payload["saida"].(string), "10.0.0.12") {
			t.Fatalf("saída vazou IP: %v", payload)
		}
	}

	// Produção não escreve: nível 3 acima do teto readonly.
	antes := len(*comandos)
	payload, isError := chamarFerramenta(t, server, "run_template", map[string]any{
		"template": "reiniciar-servico", "host": "db1",
		"params": map[string]any{"service": "nginx"},
	})
	if !isError || len(*comandos) != antes {
		t.Fatalf("producao não deveria reiniciar serviço: %v %v", payload, *comandos)
	}
}

func TestTemplateParametroInvalidoEInjecao(t *testing.T) {
	t.Parallel()
	server, comandos := novoServidorMCPTeste(t)
	casos := []map[string]any{
		{"template": "logs-recentes", "host": "web1", "params": map[string]any{"unit": "nginx; reboot"}},
		{"template": "logs-recentes", "host": "web1", "params": map[string]any{"lines": float64(999)}},
		{"template": "saude-host", "host": "web1", "params": map[string]any{"comando": "id"}},
		{"template": "reiniciar-servico", "host": "web1", "params": map[string]any{"service": "--all"}},
		{"template": "nao-existe", "host": "web1"},
	}
	for _, args := range casos {
		antes := len(*comandos)
		payload, isError := chamarFerramenta(t, server, "run_template", args)
		if !isError || len(*comandos) != antes {
			t.Fatalf("deveria negar %v: %v", args, payload)
		}
	}
}

func TestTemplateEscritaComAprovacaoUmaVez(t *testing.T) {
	t.Parallel()
	server, comandos := novoServidorMCPTeste(t)
	args := map[string]any{
		"template": "reiniciar-servico", "host": "web1",
		"params": map[string]any{"service": "nginx"},
	}
	// Sem aprovação: negado, nada executa.
	if payload, isError := chamarFerramenta(t, server, "run_template", args); !isError {
		t.Fatalf("sem aprovação deveria negar: %v", payload)
	}
	escreverAprovacaoTemplate(t, server.approvalPath, map[string]any{
		"host": "web1", "template": "reiniciar-servico", "service": "nginx",
	})
	payload, isError := chamarFerramenta(t, server, "run_template", args)
	if isError || payload["aprovado_por"] != "thalis" {
		t.Fatalf("com aprovação deveria executar: %v", payload)
	}
	// Reuso: aprovação consumida, segunda vez nega.
	if payload, isError := chamarFerramenta(t, server, "run_template", args); !isError {
		t.Fatalf("reuso de aprovação deveria negar: %v", payload)
	}
	// restart + is-active, uma única vez cada (reuso negado acima).
	if len(*comandos) != 2 || !strings.Contains((*comandos)[1], "is-active") {
		t.Fatalf("deveria ter executado restart+is-active uma vez: %v", *comandos)
	}
}

func TestTemplatePoliticaListaECategoria(t *testing.T) {
	t.Parallel()
	server, _ := novoServidorMCPTeste(t)
	server.cfg.MCP.Groups["producao"] = config.MCPGroupPolicy{
		Mode: config.MCPModeReadonly, Categories: []string{"analise"},
	}
	// logs-recentes é diagnostico: fora da categoria do grupo.
	payload, isError := chamarFerramenta(t, server, "run_template",
		map[string]any{"template": "logs-recentes", "host": "db1"})
	if !isError {
		t.Fatalf("categoria fora da política deveria negar: %v", payload)
	}
	server.cfg.MCP.Groups["producao"] = config.MCPGroupPolicy{
		Mode: config.MCPModeReadonly, Templates: []string{"disco-memoria"},
	}
	payload, isError = chamarFerramenta(t, server, "run_template",
		map[string]any{"template": "saude-host", "host": "db1"})
	if !isError {
		t.Fatalf("template fora da lista deveria negar: %v", payload)
	}
}

func servidorComK8sTeste(t *testing.T) (*MCPServer, *fakeK8sRunner, *fakeK8sAuditor) {
	t.Helper()
	server, _ := novoServidorMCPTeste(t)
	runner := &fakeK8sRunner{output: "ok\n"}
	auditor := &fakeK8sAuditor{}
	svc := testK8sService(runner, auditor)
	svc.ApprovalPath = server.approvalPath
	server.SetK8sService(svc)
	return server, runner, auditor
}

func TestTemplateK8sAnaliseEProducaoNaoImplanta(t *testing.T) {
	t.Parallel()
	server, runner, auditor := servidorComK8sTeste(t)

	payload, isError := chamarFerramenta(t, server, "run_template", map[string]any{
		"template": "saude-namespace", "context": "lab", "namespace": "producao",
	})
	if isError {
		t.Fatalf("saude-namespace em producao deveria passar: %v", payload)
	}
	// Produção não implanta, mesmo com aprovação no arquivo.
	escreverAprovacaoTemplate(t, server.approvalPath, map[string]any{
		"context": "lab", "namespace": "producao",
		"template": "rollout-restart", "name": "web",
	})
	antes := len(runner.calls)
	payload, isError = chamarFerramenta(t, server, "run_template", map[string]any{
		"template": "rollout-restart", "context": "lab", "namespace": "producao",
		"params": map[string]any{"deployment": "web"},
	})
	if !isError || len(runner.calls) != antes {
		t.Fatalf("producao não deveria implantar: %v", payload)
	}
	// Auditoria carrega template/categoria/nível.
	ultimo := auditor.records[len(auditor.records)-1]
	if ultimo.Template != "rollout-restart" || ultimo.Categoria != "implantacao" || ultimo.Nivel != 3 {
		t.Fatalf("auditoria sem template/categoria/nível: %+v", ultimo)
	}
}

func TestTemplateK8sNivel4ExigeReforcadaEDryRun(t *testing.T) {
	t.Parallel()
	server, runner, _ := servidorComK8sTeste(t)
	// Laboratório padrão vai até 3: nível 4 negado.
	payload, isError := chamarFerramenta(t, server, "run_template", map[string]any{
		"template": "atualizar-imagem-deploy", "context": "lab", "namespace": "laboratorio",
		"params": map[string]any{"deployment": "web", "container": "web", "imagem": "app:2.0"},
	})
	if !isError {
		t.Fatalf("nível 4 sem max_level deveria negar: %v", payload)
	}
	// Grupo nomeado com max_level 4: sem confirmação exata, nega.
	svc := server.k8sService
	ctx := svc.Config.Contexts[0]
	pol := ctx.Namespaces["laboratorio"]
	pol.MaxLevel = 4
	ctx.Namespaces["laboratorio"] = pol
	svc.Config.Contexts[0] = ctx

	args := map[string]any{
		"template": "atualizar-imagem-deploy", "context": "lab", "namespace": "laboratorio",
		"params": map[string]any{"deployment": "web", "container": "web", "imagem": "app:2.0"},
	}
	escreverAprovacaoTemplate(t, server.approvalPath, map[string]any{
		"context": "lab", "namespace": "laboratorio",
		"template": "atualizar-imagem-deploy", "name": "web",
	})
	if payload, isError := chamarFerramenta(t, server, "run_template", args); !isError {
		t.Fatalf("nível 4 sem confirmacao deveria negar: %v", payload)
	}
	escreverAprovacaoTemplate(t, server.approvalPath, map[string]any{
		"context": "lab", "namespace": "laboratorio",
		"template": "atualizar-imagem-deploy", "name": "web",
		"confirmacao": "atualizar-imagem-deploy:laboratorio/web",
	})
	payload, isError = chamarFerramenta(t, server, "run_template", args)
	if isError {
		t.Fatalf("nível 4 com reforçada deveria executar: %v", payload)
	}
	// Dry-run antes da escrita e rollout status depois, nessa ordem.
	if len(runner.calls) != 3 || !strings.Contains(strings.Join(runner.calls[0], " "), "--dry-run=server") ||
		strings.Contains(strings.Join(runner.calls[1], " "), "--dry-run") ||
		!strings.Contains(strings.Join(runner.calls[2], " "), "rollout status") {
		t.Fatalf("ordem dry-run/escrita/rollout errada: %v", runner.calls)
	}
	// Injeção na imagem é negada antes de qualquer chamada.
	antes := len(runner.calls)
	args["params"] = map[string]any{"deployment": "web", "container": "web", "imagem": "app:2.0; rm -rf"}
	if payload, isError := chamarFerramenta(t, server, "run_template", args); !isError || len(runner.calls) != antes {
		t.Fatalf("imagem com injeção deveria negar: %v", payload)
	}
}

func TestTemplateManifestoNomeLogico(t *testing.T) {
	t.Parallel()
	server, runner, _ := servidorComK8sTeste(t)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "web.yaml"), []byte("apiVersion: v1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	svc := server.k8sService
	ctx := svc.Config.Contexts[0]
	ctx.ManifestsDir = dir
	pol := ctx.Namespaces["laboratorio"]
	pol.MaxLevel = 4
	ctx.Namespaces["laboratorio"] = pol
	svc.Config.Contexts[0] = ctx

	// Caminho como nome lógico é injeção de path: negado.
	payload, isError := chamarFerramenta(t, server, "run_template", map[string]any{
		"template": "aplicar-manifesto-revisado", "context": "lab", "namespace": "laboratorio",
		"params": map[string]any{"manifesto": "../segredo"},
	})
	if !isError || len(runner.calls) != 0 {
		t.Fatalf("path traversal deveria negar: %v", payload)
	}
	escreverAprovacaoTemplate(t, server.approvalPath, map[string]any{
		"context": "lab", "namespace": "laboratorio",
		"template": "aplicar-manifesto-revisado", "name": "web",
		"confirmacao": "aplicar-manifesto-revisado:laboratorio/web",
	})
	payload, isError = chamarFerramenta(t, server, "run_template", map[string]any{
		"template": "aplicar-manifesto-revisado", "context": "lab", "namespace": "laboratorio",
		"params": map[string]any{"manifesto": "web"},
	})
	if isError {
		t.Fatalf("manifesto revisado deveria aplicar: %v", payload)
	}
	raw, _ := json.Marshal(payload)
	if strings.Contains(string(raw), dir) {
		t.Fatalf("resposta vazou caminho do manifesto: %s", raw)
	}
}
