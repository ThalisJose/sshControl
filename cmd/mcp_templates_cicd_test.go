package cmd

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/alexeiev/sshControl/config"
)

const tokenCicdTeste = "token-secreto-que-nao-pode-vazar"

// servidorCicdTeste sobe mock HTTP local dos três serviços e um servidor
// MCP com ambientes laboratorio (escrita aprovada) e producao (readonly).
func servidorCicdTeste(t *testing.T) (*MCPServer, *atomic.Int32) {
	t.Helper()
	var chamadas atomic.Int32
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		chamadas.Add(1)
		// A credencial tem que chegar no header, nunca na URL.
		if strings.Contains(r.URL.String(), tokenCicdTeste) {
			t.Errorf("token vazou na URL: %s", r.URL)
		}
		autenticado := r.Header.Get("PRIVATE-TOKEN") == tokenCicdTeste ||
			r.Header.Get("Authorization") == "Bearer "+tokenCicdTeste
		if usuario, segredo, ok := r.BasicAuth(); ok && usuario == "robot" && segredo == tokenCicdTeste {
			autenticado = true
		}
		if !autenticado {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasSuffix(r.URL.Path, "/pipelines") && r.Method == http.MethodGet:
			_, _ = w.Write([]byte(`[{"id":42,"status":"failed","ref":"main","sha":"abc123"}]`))
		case strings.HasSuffix(r.URL.Path, "/jobs"):
			_, _ = w.Write([]byte(`[{"id":7,"name":"test","stage":"test","failure_reason":"script_failure"}]`))
		case strings.HasSuffix(r.URL.Path, "/retry"):
			_, _ = w.Write([]byte(`{"id":42,"status":"pending"}`))
		case strings.HasSuffix(r.URL.Path, "/repositories"):
			_, _ = w.Write([]byte(`[{"name":"laboratorio/app","artifact_count":3,"update_time":"2026-12-20T00:00:00Z"}]`))
		case strings.HasSuffix(r.URL.Path, "/artifacts"):
			_, _ = w.Write([]byte(`[{"digest":"sha256:abc","push_time":"2026-12-20T00:00:00Z","tags":[{"name":"v1"}]}]`))
		case strings.Contains(r.URL.Path, "/vulnerabilities"):
			_, _ = w.Write([]byte(`{"application/vnd.security.vulnerability.report; version=1.1":{"vulnerabilities":[{"id":"CVE-1","severity":"High"},{"id":"CVE-2","severity":"Critical"}]}}`))
		case strings.HasSuffix(r.URL.Path, "/summary"):
			_, _ = w.Write([]byte(`{"quota":{"hard":{"storage":1000},"used":{"storage":250}}}`))
		case strings.HasSuffix(r.URL.Path, "/managed-resources"):
			_, _ = w.Write([]byte(`{"items":[{"kind":"Deployment","name":"web","namespace":"laboratorio","status":"OutOfSync","health":{"status":"Degraded"}},{"kind":"Service","name":"web","namespace":"laboratorio","status":"Synced"}]}`))
		case strings.HasSuffix(r.URL.Path, "/sync"):
			_, _ = w.Write([]byte(`{"status":{"sync":{"status":"Synced"},"health":{"status":"Healthy"}}}`))
		case strings.Contains(r.URL.Path, "/applications/"):
			_, _ = w.Write([]byte(`{"status":{"sync":{"status":"OutOfSync","revision":"abc123"},"health":{"status":"Degraded"},"history":[{"id":1,"revision":"abc123","deployedAt":"2026-12-20T00:00:00Z"}]}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(mock.Close)
	t.Setenv("SC_MCP_TESTE_GITLAB", tokenCicdTeste)
	t.Setenv("SC_MCP_TESTE_ARGOCD", tokenCicdTeste)
	t.Setenv("SC_MCP_TESTE_HARBOR", "robot:"+tokenCicdTeste)

	servicos := func() (config.MCPCicdServico, config.MCPCicdServico, config.MCPCicdServico) {
		return config.MCPCicdServico{Endpoint: mock.URL, TokenEnv: "SC_MCP_TESTE_GITLAB", Escopos: []string{"grupo/app"}},
			config.MCPCicdServico{Endpoint: mock.URL, TokenEnv: "SC_MCP_TESTE_HARBOR", Escopos: []string{"laboratorio"}},
			config.MCPCicdServico{Endpoint: mock.URL, TokenEnv: "SC_MCP_TESTE_ARGOCD", Escopos: []string{"web"}}
	}
	gitlab, harbor, argocd := servicos()
	server, _ := novoServidorMCPTeste(t)
	server.cfg.MCP.Cicd = []config.MCPCicdAmbiente{
		{Name: "laboratorio", Mode: config.MCPModeReadwriteApproved, MaxLevel: 4,
			GitLab: gitlab, Harbor: harbor, ArgoCD: argocd},
		{Name: "producao", Mode: config.MCPModeReadwriteApproved, MaxLevel: 4,
			GitLab: gitlab, Harbor: harbor, ArgoCD: argocd},
	}
	return server, &chamadas
}

func TestTemplatesCicdLeituraSemToken(t *testing.T) {
	server, _ := servidorCicdTeste(t)
	casos := []map[string]any{
		{"template": "gitlab-pipeline-status", "ambiente": "laboratorio", "params": map[string]any{"projeto": "grupo/app"}},
		{"template": "gitlab-jobs-falhando", "ambiente": "laboratorio", "params": map[string]any{"projeto": "grupo/app", "pipeline": float64(42)}},
		{"template": "harbor-repositorios", "ambiente": "laboratorio", "params": map[string]any{"projeto": "laboratorio"}},
		{"template": "harbor-tags-recentes", "ambiente": "laboratorio", "params": map[string]any{"projeto": "laboratorio", "repositorio": "app"}},
		{"template": "harbor-vulnerabilidades", "ambiente": "laboratorio", "params": map[string]any{"projeto": "laboratorio", "repositorio": "app", "referencia": "v1"}},
		{"template": "harbor-quota", "ambiente": "laboratorio", "params": map[string]any{"projeto": "laboratorio"}},
		{"template": "argocd-app-status", "ambiente": "laboratorio", "params": map[string]any{"app": "web"}},
		{"template": "argocd-app-diff", "ambiente": "laboratorio", "params": map[string]any{"app": "web"}},
		{"template": "argocd-historico", "ambiente": "laboratorio", "params": map[string]any{"app": "web"}},
	}
	for _, args := range casos {
		payload, isError := chamarFerramenta(t, server, "run_template", args)
		if isError {
			t.Fatalf("%s deveria passar: %v", args["template"], payload)
		}
		raw, _ := json.Marshal(payload)
		if strings.Contains(string(raw), tokenCicdTeste) {
			t.Fatalf("%s vazou token: %s", args["template"], raw)
		}
	}
	// Auditoria completa, sem token.
	auditoria, err := os.ReadFile(server.AuditLogPath())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(auditoria), tokenCicdTeste) {
		t.Fatal("auditoria vazou token")
	}
	for _, campo := range []string{`"origem"`, `"task"`, `"llm"`, `"ip_origem"`, `"template"`, `"categoria"`, `"nivel"`, `"decisao"`} {
		if !strings.Contains(string(auditoria), campo) {
			t.Fatalf("auditoria sem campo %s", campo)
		}
	}
}

func TestTemplatesCicdNegadoEscopoEProducao(t *testing.T) {
	server, chamadas := servidorCicdTeste(t)
	antes := chamadas.Load()
	// Fora do escopo fechado: negado sem chamar o serviço.
	payload, isError := chamarFerramenta(t, server, "run_template", map[string]any{
		"template": "gitlab-pipeline-status", "ambiente": "laboratorio",
		"params": map[string]any{"projeto": "outro/grupo"},
	})
	if !isError || chamadas.Load() != antes {
		t.Fatalf("fora do escopo deveria negar sem chamar: %v", payload)
	}
	// Injeção no projeto: negado.
	payload, isError = chamarFerramenta(t, server, "run_template", map[string]any{
		"template": "argocd-app-status", "ambiente": "laboratorio",
		"params": map[string]any{"app": "web; reboot"},
	})
	if !isError || chamadas.Load() != antes {
		t.Fatalf("injeção deveria negar sem chamar: %v", payload)
	}
	// Produção nunca escreve, mesmo com modo/max_level errados no config
	// e aprovação no arquivo.
	escreverAprovacaoTemplate(t, server.approvalPath, map[string]any{
		"ambiente": "producao", "template": "argocd-sync", "alvo": "web",
		"confirmacao": "argocd-sync:producao/web",
	})
	payload, isError = chamarFerramenta(t, server, "run_template", map[string]any{
		"template": "argocd-sync", "ambiente": "producao",
		"params": map[string]any{"app": "web"},
	})
	if !isError || chamadas.Load() != antes {
		t.Fatalf("producao não deveria sincronizar: %v", payload)
	}
}

func TestTemplatesCicdEscritaComAprovacao(t *testing.T) {
	server, chamadas := servidorCicdTeste(t)
	retry := map[string]any{
		"template": "gitlab-retry-pipeline", "ambiente": "laboratorio",
		"params": map[string]any{"projeto": "grupo/app", "pipeline": float64(42)},
	}
	if payload, isError := chamarFerramenta(t, server, "run_template", retry); !isError {
		t.Fatalf("retry sem aprovação deveria negar: %v", payload)
	}
	escreverAprovacaoTemplate(t, server.approvalPath, map[string]any{
		"ambiente": "laboratorio", "template": "gitlab-retry-pipeline", "alvo": "grupo/app",
	})
	payload, isError := chamarFerramenta(t, server, "run_template", retry)
	if isError || payload["aprovado_por"] != "thalis" {
		t.Fatalf("retry com aprovação deveria executar: %v", payload)
	}
	if payload, isError := chamarFerramenta(t, server, "run_template", retry); !isError {
		t.Fatalf("reuso de aprovação deveria negar: %v", payload)
	}

	// Sync nível 4: sem confirmacao exata nega; com, executa uma vez.
	sync := map[string]any{
		"template": "argocd-sync", "ambiente": "laboratorio",
		"params": map[string]any{"app": "web"},
	}
	escreverAprovacaoTemplate(t, server.approvalPath, map[string]any{
		"ambiente": "laboratorio", "template": "argocd-sync", "alvo": "web",
	})
	antes := chamadas.Load()
	if payload, isError := chamarFerramenta(t, server, "run_template", sync); !isError || chamadas.Load() != antes {
		t.Fatalf("sync nível 4 sem confirmacao deveria negar: %v", payload)
	}
	escreverAprovacaoTemplate(t, server.approvalPath, map[string]any{
		"ambiente": "laboratorio", "template": "argocd-sync", "alvo": "web",
		"confirmacao": "argocd-sync:laboratorio/web",
	})
	payload, isError = chamarFerramenta(t, server, "run_template", sync)
	if isError {
		t.Fatalf("sync com reforçada deveria executar: %v", payload)
	}
	raw, _ := json.Marshal(payload)
	if strings.Contains(string(raw), tokenCicdTeste) {
		t.Fatalf("sync vazou token: %s", raw)
	}
}

// Refinamentos 1-9: comandos novos e alias do nome antigo.
func TestTemplatesRefinamentos(t *testing.T) {
	t.Parallel()
	server, comandos := novoServidorMCPTeste(t)
	for template, esperado := range map[string]string{
		"saude-host":        "loadavg",
		"disco-memoria":     "df -i",
		"status-servico":    "is-active",
		"logs-recentes":     "--since -1h",
		"reiniciar-servico": "is-active",
	} {
		params := map[string]any{}
		switch template {
		case "status-servico", "reiniciar-servico":
			params["service"] = "nginx"
		case "logs-recentes":
			params["since"] = "1h"
			params["prioridade"] = "err"
		}
		if template == "reiniciar-servico" {
			escreverAprovacaoTemplate(t, server.approvalPath, map[string]any{
				"host": "web1", "template": template, "service": "nginx",
			})
		}
		payload, isError := chamarFerramenta(t, server, "run_template", map[string]any{
			"template": template, "host": "web1", "params": params,
		})
		if isError {
			t.Fatalf("%s falhou: %v", template, payload)
		}
		if !strings.Contains(strings.Join(*comandos, "\n"), esperado) {
			t.Fatalf("%s sem %q em %v", template, esperado, *comandos)
		}
	}
	// since/prioridade fora da lista fechada: negado.
	for _, params := range []map[string]any{
		{"since": "ontem; reboot"}, {"prioridade": "err; reboot"},
	} {
		if payload, isError := chamarFerramenta(t, server, "run_template", map[string]any{
			"template": "logs-recentes", "host": "web1", "params": params,
		}); !isError {
			t.Fatalf("logs-recentes com %v deveria negar: %v", params, payload)
		}
	}
	// Alias antigo resolve para o nome atual; catálogo só mostra o atual.
	template, ok := mcpTemplatePorNome("atualizar-namespace")
	if !ok || template.Nome != "atualizar-imagem-deploy" {
		t.Fatalf("alias não resolveu: %+v", template)
	}
	payload, _ := chamarFerramenta(t, server, "list_templates", map[string]any{"alvo": "argocd"})
	if got := len(payload["templates"].([]map[string]any)); got != 4 {
		t.Fatalf("filtro argocd deveria dar 4, deu %d", got)
	}
}
