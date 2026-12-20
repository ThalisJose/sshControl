package cmd

// Templates CI/CD do 'sc mcp': GitLab, Harbor e Argo CD no mesmo modelo
// dos demais templates — finalidade nomeada, categoria, nível de acesso,
// política por ambiente e auditoria completa. O agente escolhe o template
// e o ambiente pelo nome público; endpoint e credencial vivem só no
// config/ambiente do processo e nunca aparecem em resposta, erro ou log.
//
// Leitura nível 1-2 (status de pipeline, jobs falhando, repositórios/tags,
// vulnerabilidades, quota, sync/health, diff resumido, histórico). Escrita
// nível 3-4 (retry de pipeline, sync do Argo CD) só com aprovação fora do
// canal, uso único; ambiente de produção é sempre somente leitura.
//
// Credencial: token_env (variável do processo) ou token_file (0600).
// GitLab usa header PRIVATE-TOKEN; Argo CD, Bearer; Harbor, Basic com
// "usuario:segredo" (conta robô) no mesmo campo. Escopos do serviço são a
// lista fechada de projetos/apps; fora dela, negado e auditado.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/alexeiev/sshControl/config"
)

// mcpTemplatesCicd é o catálogo CI/CD, anexado ao catálogo geral.
func mcpTemplatesCicd() []MCPTemplate {
	return []MCPTemplate{
		// --- GitLab ---
		{
			Nome: "gitlab-pipeline-status", Categoria: config.MCPCategoriaAnalise, Nivel: 1, Alvo: "gitlab",
			Descricao: "Últimas pipelines de um projeto GitLab (status, ref e duração)",
			Timeout:   30 * time.Second,
			Params: []MCPTemplateParam{
				{Nome: "projeto", Tipo: "string", Obrigatorio: true, Descricao: "projeto no formato grupo/projeto"},
				{Nome: "ref", Tipo: "string", Descricao: "branch/tag (opcional)"},
			},
		},
		{
			Nome: "gitlab-jobs-falhando", Categoria: config.MCPCategoriaDiagnostico, Nivel: 1, Alvo: "gitlab",
			Descricao: "Jobs falhando de uma pipeline GitLab (nome, stage e motivo)",
			Timeout:   30 * time.Second,
			Params: []MCPTemplateParam{
				{Nome: "projeto", Tipo: "string", Obrigatorio: true, Descricao: "projeto no formato grupo/projeto"},
				{Nome: "pipeline", Tipo: "inteiro", Obrigatorio: true, Minimo: 1, Maximo: 1 << 31, Descricao: "id da pipeline"},
			},
		},
		{
			Nome: "gitlab-retry-pipeline", Categoria: config.MCPCategoriaManutencao, Nivel: 3, Alvo: "gitlab",
			Descricao: "Retry de uma pipeline GitLab (escrita aprovada, nunca em produção)",
			Timeout:   60 * time.Second,
			Params: []MCPTemplateParam{
				{Nome: "projeto", Tipo: "string", Obrigatorio: true, Descricao: "projeto no formato grupo/projeto"},
				{Nome: "pipeline", Tipo: "inteiro", Obrigatorio: true, Minimo: 1, Maximo: 1 << 31, Descricao: "id da pipeline"},
			},
		},
		// --- Harbor ---
		{
			Nome: "harbor-repositorios", Categoria: config.MCPCategoriaAnalise, Nivel: 1, Alvo: "harbor",
			Descricao: "Repositórios de um projeto Harbor com atualização recente",
			Timeout:   30 * time.Second,
			Params: []MCPTemplateParam{
				{Nome: "projeto", Tipo: "string", Obrigatorio: true, Descricao: "projeto Harbor"},
			},
		},
		{
			Nome: "harbor-tags-recentes", Categoria: config.MCPCategoriaAnalise, Nivel: 1, Alvo: "harbor",
			Descricao: "Artefatos/tags recentes de um repositório Harbor",
			Timeout:   30 * time.Second,
			Params: []MCPTemplateParam{
				{Nome: "projeto", Tipo: "string", Obrigatorio: true, Descricao: "projeto Harbor"},
				{Nome: "repositorio", Tipo: "string", Obrigatorio: true, Descricao: "repositório dentro do projeto"},
			},
		},
		{
			Nome: "harbor-vulnerabilidades", Categoria: config.MCPCategoriaDiagnostico, Nivel: 2, Alvo: "harbor",
			Descricao: "Resumo de vulnerabilidades de um artefato Harbor por severidade (leitura sensível)",
			Timeout:   60 * time.Second,
			Params: []MCPTemplateParam{
				{Nome: "projeto", Tipo: "string", Obrigatorio: true, Descricao: "projeto Harbor"},
				{Nome: "repositorio", Tipo: "string", Obrigatorio: true, Descricao: "repositório dentro do projeto"},
				{Nome: "referencia", Tipo: "string", Obrigatorio: true, Descricao: "tag ou digest do artefato"},
			},
		},
		{
			Nome: "harbor-quota", Categoria: config.MCPCategoriaAnalise, Nivel: 1, Alvo: "harbor",
			Descricao: "Quota de armazenamento de um projeto Harbor (limite e uso)",
			Timeout:   30 * time.Second,
			Params: []MCPTemplateParam{
				{Nome: "projeto", Tipo: "string", Obrigatorio: true, Descricao: "projeto Harbor"},
			},
		},
		// --- Argo CD ---
		{
			Nome: "argocd-app-status", Categoria: config.MCPCategoriaAnalise, Nivel: 1, Alvo: "argocd",
			Descricao: "Sync, health e revisão de uma aplicação Argo CD",
			Timeout:   30 * time.Second,
			Params: []MCPTemplateParam{
				{Nome: "app", Tipo: "string", Obrigatorio: true, Descricao: "aplicação Argo CD"},
			},
		},
		{
			Nome: "argocd-app-diff", Categoria: config.MCPCategoriaDiagnostico, Nivel: 2, Alvo: "argocd",
			Descricao: "Diff resumido de uma aplicação Argo CD: recursos fora de sync (leitura sensível)",
			Timeout:   60 * time.Second,
			Params: []MCPTemplateParam{
				{Nome: "app", Tipo: "string", Obrigatorio: true, Descricao: "aplicação Argo CD"},
			},
		},
		{
			Nome: "argocd-historico", Categoria: config.MCPCategoriaAnalise, Nivel: 1, Alvo: "argocd",
			Descricao: "Histórico de deploys de uma aplicação Argo CD",
			Timeout:   30 * time.Second,
			Params: []MCPTemplateParam{
				{Nome: "app", Tipo: "string", Obrigatorio: true, Descricao: "aplicação Argo CD"},
			},
		},
		{
			Nome: "argocd-sync", Categoria: config.MCPCategoriaImplantacao, Nivel: 4, Alvo: "argocd",
			Descricao: "Sync de uma aplicação Argo CD (escrita crítica, aprovação reforçada, nunca em produção)",
			Timeout:   120 * time.Second,
			Params: []MCPTemplateParam{
				{Nome: "app", Tipo: "string", Obrigatorio: true, Descricao: "aplicação Argo CD"},
			},
		},
	}
}

var (
	// Projeto GitLab grupo/subgrupo/projeto; Harbor/Argo nomes simples.
	mcpCicdProjetoGitLabRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]*(/[A-Za-z0-9][A-Za-z0-9_.-]*)+$`)
	mcpCicdNomeRe          = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,127}$`)
	mcpCicdRefRe           = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_./-]{0,127}$`)
	mcpCicdReferenciaRe    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}(:[A-Za-z0-9_.-]{1,64})?$|^sha256:[a-f0-9]{64}$`)
)

// mcpCicdHTTP é injetável para testes com mock local.
var mcpCicdHTTP = &http.Client{Timeout: 30 * time.Second}

func mcpCicdServico(ambiente config.MCPCicdAmbiente, alvo string) config.MCPCicdServico {
	switch alvo {
	case "gitlab":
		return ambiente.GitLab
	case "harbor":
		return ambiente.Harbor
	default:
		return ambiente.ArgoCD
	}
}

// mcpCicdMaxLevel resolve o teto do ambiente: produção sempre até 2.
func mcpCicdMaxLevel(ambiente config.MCPCicdAmbiente) int {
	maxLevel := ambiente.MaxLevel
	if maxLevel == 0 {
		if ambiente.Mode == config.MCPModeReadwriteApproved {
			maxLevel = config.MCPNivelEscritaAprovada
		} else {
			maxLevel = config.MCPNivelLeituraSensivel
		}
	}
	producao := map[string]bool{"prod": true, "producao": true, "produção": true, "production": true}
	if ambiente.Mode != config.MCPModeReadwriteApproved || producao[strings.ToLower(ambiente.Name)] {
		if maxLevel > config.MCPNivelLeituraSensivel {
			maxLevel = config.MCPNivelLeituraSensivel
		}
	}
	return maxLevel
}

// mcpCicdToken lê a credencial de onde só o processo alcança. O valor
// nunca é devolvido ao agente nem gravado em auditoria.
func mcpCicdToken(servico config.MCPCicdServico) (string, error) {
	if servico.TokenEnv != "" {
		if token := strings.TrimSpace(os.Getenv(servico.TokenEnv)); token != "" {
			return token, nil
		}
	}
	if servico.TokenFile != "" {
		path := expandHomePath(servico.TokenFile)
		info, err := os.Stat(path)
		if err != nil {
			return "", errors.New("credencial CI/CD indisponível")
		}
		if info.Mode().Perm()&0o077 != 0 {
			return "", errors.New("arquivo de credencial CI/CD com permissão larga demais (exige 0600)")
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return "", errors.New("credencial CI/CD indisponível")
		}
		if token := strings.TrimSpace(string(data)); token != "" {
			return token, nil
		}
	}
	return "", errors.New("credencial CI/CD não configurada para este ambiente")
}

// mcpCicdChamada faz a chamada HTTP fixa do template. Erros voltam
// genéricos (status), sem endpoint, header ou corpo bruto do serviço.
func mcpCicdChamada(ctx context.Context, alvo string, servico config.MCPCicdServico, metodo, caminho string, query url.Values) (any, int, error) {
	token, err := mcpCicdToken(servico)
	if err != nil {
		return nil, 0, err
	}
	endpoint := strings.TrimRight(servico.Endpoint, "/") + caminho
	if len(query) > 0 {
		endpoint += "?" + query.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, metodo, endpoint, strings.NewReader("{}"))
	if err != nil {
		return nil, 0, errors.New("chamada CI/CD inválida")
	}
	req.Header.Set("Accept", "application/json")
	if metodo == http.MethodPost {
		req.Header.Set("Content-Type", "application/json")
	}
	switch alvo {
	case "gitlab":
		req.Header.Set("PRIVATE-TOKEN", token)
	case "harbor":
		usuario, segredo, ok := strings.Cut(token, ":")
		if !ok {
			return nil, 0, errors.New("credencial Harbor deve ser usuario:segredo da conta robô")
		}
		req.SetBasicAuth(usuario, segredo)
	default: // argocd
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := mcpCicdHTTP.Do(req)
	if err != nil {
		return nil, 0, errors.New("serviço CI/CD inalcançável neste ambiente")
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, resp.StatusCode, fmt.Errorf("serviço CI/CD respondeu HTTP %d", resp.StatusCode)
	}
	var decoded any
	if len(body) > 0 {
		if err := json.Unmarshal(body, &decoded); err != nil {
			return nil, resp.StatusCode, errors.New("resposta CI/CD ilegível")
		}
	}
	return decoded, resp.StatusCode, nil
}

// --- resumos sanitizados: só campos nomeados, nunca o JSON bruto ---

func cicdMap(v any) map[string]any {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return map[string]any{}
}

func cicdLista(v any) []any {
	if l, ok := v.([]any); ok {
		return l
	}
	return nil
}

func cicdTexto(m map[string]any, chaves ...string) string {
	for _, chave := range chaves {
		if texto, ok := m[chave].(string); ok && texto != "" {
			if len(texto) > 200 {
				texto = texto[:200]
			}
			return texto
		}
		if numero, ok := m[chave].(float64); ok {
			return strconv.FormatInt(int64(numero), 10)
		}
	}
	return ""
}

func cicdLinhas(itens []any, limite int, formatar func(map[string]any) string) string {
	linhas := []string{}
	for i, item := range itens {
		if i >= limite {
			linhas = append(linhas, fmt.Sprintf("... e mais %d", len(itens)-limite))
			break
		}
		linhas = append(linhas, formatar(cicdMap(item)))
	}
	if len(linhas) == 0 {
		return "(nenhum item)"
	}
	return strings.Join(linhas, "\n")
}

// runTemplateCicd executa um template GitLab/Harbor/Argo CD com política
// por ambiente, escopo fechado, aprovação em escrita e auditoria completa.
func (s *MCPServer) runTemplateCicd(template MCPTemplate, nomeAmbiente string, params map[string]any, record mcpAuditRecord, start time.Time) (map[string]any, error) {
	negar := func(err error) (map[string]any, error) {
		record.Detalhe = err.Error()
		s.auditar(record, start)
		return nil, err
	}
	ambiente, ok := s.cfg.MCPCicdAmbientePorNome(nomeAmbiente)
	if !ok || ambiente.Mode == config.MCPModeDenied {
		return negar(errors.New("ambiente CI/CD não disponível"))
	}
	record.Alvo.Contexto = ambiente.Name
	record.Alvo.Modo = ambiente.Mode
	if err := templatePermitido(template, mcpCicdMaxLevel(ambiente), ambiente.Templates, ambiente.Categories); err != nil {
		return negar(err)
	}
	servico := mcpCicdServico(ambiente, template.Alvo)
	if strings.TrimSpace(servico.Endpoint) == "" {
		return negar(errors.New("serviço CI/CD não configurado neste ambiente"))
	}

	// Escopo: projeto/app do parâmetro precisa estar na lista fechada.
	escopo, _ := params["projeto"].(string)
	if escopo == "" {
		escopo, _ = params["app"].(string)
	}
	record.Alvo.Nome = escopo
	if !contemString(servico.Escopos, escopo) {
		return negar(errors.New("projeto/app fora do escopo permitido neste ambiente"))
	}

	metodo, caminho, query, resumo, err := mcpCicdRota(template, params)
	if err != nil {
		return negar(err)
	}

	aprovador := ""
	if template.Nivel >= 3 {
		aprovador, err = s.consumirAprovacaoCicd(ambiente.Name, template, escopo)
		if err != nil {
			return negar(err)
		}
		record.Aprovador = aprovador
	}
	if err := s.auditor.verificar(); err != nil {
		return negar(errors.New("auditoria indisponível; nada foi executado"))
	}

	ctx, cancel := context.WithTimeout(context.Background(), template.Timeout)
	defer cancel()
	decoded, status, err := mcpCicdChamada(ctx, template.Alvo, servico, metodo, caminho, query)
	if err != nil {
		record.Detalhe = err.Error()
		record.Decisao = decisaoTemplate(template, aprovador)
		if status != 0 {
			record.ExitCode = mcpIntPtr(status)
		}
		s.auditar(record, start)
		return nil, err
	}
	saida := resumo(decoded)
	if len(saida) > s.maxOutput {
		saida = strings.ToValidUTF8(saida[:s.maxOutput], "") + "\n[truncado pelo sc mcp]"
	}
	record.ExitCode = mcpIntPtr(0)
	record.Decisao = decisaoTemplate(template, aprovador)
	s.auditar(record, start)

	payload := map[string]any{
		"ambiente": ambiente.Name, "template": template.Nome, "categoria": template.Categoria,
		"nivel": template.Nivel, "exit_code": 0, "saida": saida,
		"aviso": mcpAvisoConteudoNaoConfia,
	}
	if aprovador != "" {
		payload["aprovado_por"] = aprovador
	}
	return payload, nil
}

// mcpCicdRota monta método/caminho fixos e o resumo sanitizado do template.
func mcpCicdRota(template MCPTemplate, params map[string]any) (string, string, url.Values, func(any) string, error) {
	projeto, _ := params["projeto"].(string)
	app, _ := params["app"].(string)
	switch template.Nome {
	case "gitlab-pipeline-status", "gitlab-jobs-falhando", "gitlab-retry-pipeline":
		if !mcpCicdProjetoGitLabRe.MatchString(projeto) || strings.Contains(projeto, "..") {
			return "", "", nil, nil, errors.New("parâmetro projeto inválido (use grupo/projeto)")
		}
		base := "/api/v4/projects/" + url.PathEscape(projeto)
		if template.Nome == "gitlab-pipeline-status" {
			query := url.Values{"per_page": {"5"}}
			if ref, presente := params["ref"].(string); presente {
				if !mcpCicdRefRe.MatchString(ref) || strings.Contains(ref, "..") {
					return "", "", nil, nil, errors.New("parâmetro ref inválido")
				}
				query.Set("ref", ref)
			}
			return http.MethodGet, base + "/pipelines", query, func(v any) string {
				return cicdLinhas(cicdLista(v), 5, func(m map[string]any) string {
					return fmt.Sprintf("pipeline %s %s ref=%s sha=%s", cicdTexto(m, "id"),
						cicdTexto(m, "status"), cicdTexto(m, "ref"), cicdTexto(m, "sha"))
				})
			}, nil
		}
		pipeline := params["pipeline"].(int)
		if template.Nome == "gitlab-jobs-falhando" {
			query := url.Values{"scope[]": {"failed"}, "per_page": {"20"}}
			return http.MethodGet, fmt.Sprintf("%s/pipelines/%d/jobs", base, pipeline), query, func(v any) string {
				return cicdLinhas(cicdLista(v), 20, func(m map[string]any) string {
					return fmt.Sprintf("job %s %s stage=%s motivo=%s", cicdTexto(m, "id"),
						cicdTexto(m, "name"), cicdTexto(m, "stage"), cicdTexto(m, "failure_reason"))
				})
			}, nil
		}
		return http.MethodPost, fmt.Sprintf("%s/pipelines/%d/retry", base, pipeline), nil, func(v any) string {
			m := cicdMap(v)
			return fmt.Sprintf("retry aceito: pipeline %s status=%s", cicdTexto(m, "id"), cicdTexto(m, "status"))
		}, nil

	case "harbor-repositorios", "harbor-tags-recentes", "harbor-vulnerabilidades", "harbor-quota":
		if !mcpCicdNomeRe.MatchString(projeto) {
			return "", "", nil, nil, errors.New("parâmetro projeto inválido")
		}
		base := "/api/v2.0/projects/" + url.PathEscape(projeto)
		if template.Nome == "harbor-repositorios" {
			return http.MethodGet, base + "/repositories", url.Values{"page_size": {"20"}}, func(v any) string {
				return cicdLinhas(cicdLista(v), 20, func(m map[string]any) string {
					return fmt.Sprintf("%s artefatos=%s atualizado=%s", cicdTexto(m, "name"),
						cicdTexto(m, "artifact_count"), cicdTexto(m, "update_time"))
				})
			}, nil
		}
		if template.Nome == "harbor-quota" {
			return http.MethodGet, base + "/summary", nil, func(v any) string {
				quota := cicdMap(cicdMap(v)["quota"])
				hard := cicdMap(quota["hard"])
				used := cicdMap(quota["used"])
				return fmt.Sprintf("quota projeto=%s limite_bytes=%s uso_bytes=%s",
					projeto, cicdTexto(hard, "storage"), cicdTexto(used, "storage"))
			}, nil
		}
		repositorio, _ := params["repositorio"].(string)
		if !mcpCicdRefRe.MatchString(repositorio) || strings.Contains(repositorio, "..") {
			return "", "", nil, nil, errors.New("parâmetro repositorio inválido")
		}
		// Harbor espera o repositório com barra escapada em dobro na rota.
		repoEscapado := strings.ReplaceAll(url.PathEscape(repositorio), "%2F", "%252F")
		artefatos := base + "/repositories/" + repoEscapado + "/artifacts"
		if template.Nome == "harbor-tags-recentes" {
			query := url.Values{"with_tag": {"true"}, "page_size": {"10"}, "sort": {"-push_time"}}
			return http.MethodGet, artefatos, query, func(v any) string {
				return cicdLinhas(cicdLista(v), 10, func(m map[string]any) string {
					tags := []string{}
					for _, tag := range cicdLista(m["tags"]) {
						tags = append(tags, cicdTexto(cicdMap(tag), "name"))
					}
					return fmt.Sprintf("digest=%s tags=%s push=%s", cicdTexto(m, "digest"),
						strings.Join(tags, ","), cicdTexto(m, "push_time"))
				})
			}, nil
		}
		referencia, _ := params["referencia"].(string)
		if !mcpCicdReferenciaRe.MatchString(referencia) {
			return "", "", nil, nil, errors.New("parâmetro referencia inválido (tag ou sha256:digest)")
		}
		return http.MethodGet, artefatos + "/" + url.PathEscape(referencia) + "/additions/vulnerabilities", nil,
			func(v any) string {
				// Harbor devolve mapa mime -> relatório; conta por severidade.
				contagem := map[string]int{}
				total := 0
				var coletar func(any)
				coletar = func(item any) {
					switch valor := item.(type) {
					case map[string]any:
						if severidade, ok := valor["severity"].(string); ok && valor["id"] != nil {
							contagem[strings.ToLower(severidade)]++
							total++
						}
						for _, filho := range valor {
							coletar(filho)
						}
					case []any:
						for _, filho := range valor {
							coletar(filho)
						}
					}
				}
				coletar(v)
				severidades := []string{}
				for nome := range contagem {
					severidades = append(severidades, nome)
				}
				sort.Strings(severidades)
				partes := []string{}
				for _, nome := range severidades {
					partes = append(partes, fmt.Sprintf("%s=%d", nome, contagem[nome]))
				}
				return fmt.Sprintf("vulnerabilidades total=%d %s", total, strings.Join(partes, " "))
			}, nil

	case "argocd-app-status", "argocd-app-diff", "argocd-historico", "argocd-sync":
		if !mcpCicdNomeRe.MatchString(app) {
			return "", "", nil, nil, errors.New("parâmetro app inválido")
		}
		base := "/api/v1/applications/" + url.PathEscape(app)
		switch template.Nome {
		case "argocd-app-status":
			return http.MethodGet, base, nil, func(v any) string {
				status := cicdMap(cicdMap(v)["status"])
				sync := cicdMap(status["sync"])
				health := cicdMap(status["health"])
				return fmt.Sprintf("app=%s sync=%s health=%s revisao=%s", app,
					cicdTexto(sync, "status"), cicdTexto(health, "status"), cicdTexto(sync, "revision"))
			}, nil
		case "argocd-app-diff":
			return http.MethodGet, base + "/managed-resources", nil, func(v any) string {
				fora := []any{}
				for _, item := range cicdLista(cicdMap(v)["items"]) {
					if cicdTexto(cicdMap(item), "status") == "OutOfSync" {
						fora = append(fora, item)
					}
				}
				if len(fora) == 0 {
					return "diff resumido: nenhum recurso fora de sync"
				}
				return "diff resumido, recursos fora de sync:\n" + cicdLinhas(fora, 20, func(m map[string]any) string {
					return fmt.Sprintf("%s/%s ns=%s status=%s health=%s", cicdTexto(m, "kind"),
						cicdTexto(m, "name"), cicdTexto(m, "namespace"),
						cicdTexto(m, "status"), cicdTexto(cicdMap(m["health"]), "status"))
				})
			}, nil
		case "argocd-historico":
			return http.MethodGet, base, nil, func(v any) string {
				historico := cicdLista(cicdMap(cicdMap(v)["status"])["history"])
				return cicdLinhas(historico, 10, func(m map[string]any) string {
					return fmt.Sprintf("deploy id=%s revisao=%s em=%s", cicdTexto(m, "id"),
						cicdTexto(m, "revision"), cicdTexto(m, "deployedAt"))
				})
			}, nil
		default: // argocd-sync
			return http.MethodPost, base + "/sync", nil, func(v any) string {
				status := cicdMap(cicdMap(v)["status"])
				return fmt.Sprintf("sync solicitado app=%s sync=%s health=%s", app,
					cicdTexto(cicdMap(status["sync"]), "status"),
					cicdTexto(cicdMap(status["health"]), "status"))
			}, nil
		}
	}
	return "", "", nil, nil, errors.New("template CI/CD desconhecido")
}

// consumirAprovacaoCicd valida a aprovação de template CI/CD: ambiente,
// template e alvo exatos; nível 4 exige confirmacao
// "template:ambiente/alvo". Uso único, 0600, validade curta.
func (s *MCPServer) consumirAprovacaoCicd(ambiente string, template MCPTemplate, alvo string) (string, error) {
	info, err := os.Stat(s.approvalPath)
	if err != nil {
		return "", errors.New(mcpErroSemAprovacao)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return "", errors.New("arquivo de aprovação com permissão larga demais (exige 0600); execução negada")
	}
	data, err := os.ReadFile(s.approvalPath)
	if err != nil {
		return "", errors.New(mcpErroSemAprovacao)
	}
	var approval mcpApproval
	if err := json.Unmarshal(data, &approval); err != nil {
		return "", errors.New("arquivo de aprovação ilegível; execução negada")
	}
	now := s.now()
	switch {
	case approval.Ambiente != ambiente || approval.Template != template.Nome || approval.Alvo != alvo:
		return "", errors.New(mcpErroSemAprovacao + " para este ambiente/template/alvo")
	case template.Nivel >= 4 && approval.Confirmacao != template.Nome+":"+ambiente+"/"+alvo:
		return "", errors.New("nível 4 exige aprovação reforçada com confirmacao exata; execução negada")
	case strings.TrimSpace(approval.ApprovedBy) == "":
		return "", errors.New("aprovação sem approved_by; execução negada")
	case approval.Expires <= now.Unix():
		return "", errors.New("aprovação expirada; execução negada")
	case approval.Expires > now.Add(s.approvalTTL).Unix():
		return "", fmt.Errorf("aprovação com validade longa demais (máximo %s); execução negada", s.approvalTTL)
	}
	if err := os.Remove(s.approvalPath); err != nil {
		return "", errors.New("não foi possível consumir a aprovação; execução negada")
	}
	return approval.ApprovedBy, nil
}
