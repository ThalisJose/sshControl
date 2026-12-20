package cmd

// Templates nomeados do 'sc mcp': em vez de comando solto, o agente escolhe
// uma finalidade do catálogo (análise de saúde do host, saúde de deploy,
// implantação, atualização de namespace...) e só preenche parâmetros
// tipados e validados. Os comandos/ações são fixos do template, nunca
// shell livre nem interpolação insegura.
//
// Categorias: analise, diagnostico, implantacao, atualizacao, manutencao.
// Níveis: 1 leitura, 2 leitura sensível (logs), 3 escrita com aprovação
// fora do canal, 4 escrita crítica com aprovação reforçada (confirmação
// exata no arquivo de aprovação) e dry-run antes quando o alvo permite.
//
// A política por grupo/namespace referencia templates/categorias e o nível
// máximo (max_level). Produção só análise nível 1-2; laboratório até 3 por
// padrão; nível 4 só grupo nomeado com max_level: 4. Template fora da
// política é negado e auditado. run_readonly/run_approved e k8s_* antigos
// continuam valendo (compatibilidade); template é o caminho recomendado.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/alexeiev/sshControl/config"
)

// MCPTemplateParam é um parâmetro tipado do template.
type MCPTemplateParam struct {
	Nome        string
	Tipo        string // string | inteiro
	Obrigatorio bool
	Minimo      int // inteiro
	Maximo      int // inteiro
	Padrao      int // inteiro
	Descricao   string
}

// MCPTemplate é uma finalidade nomeada do catálogo.
type MCPTemplate struct {
	Nome      string
	Descricao string
	Categoria string
	Nivel     int
	Alvo      string // ssh | k8s
	Timeout   time.Duration
	Params    []MCPTemplateParam
	// comandosSSH monta os comandos fixos (alvo ssh) a partir dos
	// parâmetros já validados. Nunca exposto em list_templates.
	comandosSSH func(params map[string]any) ([]string, error)
}

// MCPTemplates é o catálogo inicial. Ordem estável para list_templates.
func MCPTemplates() []MCPTemplate {
	return append([]MCPTemplate{
		// --- Ubuntu/host (ssh) ---
		{
			Nome: "saude-host", Categoria: config.MCPCategoriaAnalise, Nivel: 1, Alvo: "ssh",
			Descricao: "Saúde geral do host: nome, uptime, carga, memória, disco raiz e top 5 processos por memória",
			Timeout:   30 * time.Second,
			comandosSSH: func(map[string]any) ([]string, error) {
				return []string{"hostname", "uptime", "cat /proc/loadavg", "free -h", "df -h /",
					"ps -eo pid,comm,%mem,%cpu --sort=-%mem | head -n 6"}, nil
			},
		},
		{
			Nome: "disco-memoria", Categoria: config.MCPCategoriaAnalise, Nivel: 1, Alvo: "ssh",
			Descricao: "Uso de disco (filesystems reais), inodes e memória do host",
			Timeout:   30 * time.Second,
			comandosSSH: func(map[string]any) ([]string, error) {
				return []string{"df -h -x tmpfs -x devtmpfs -x squashfs -x overlay",
					"df -i -x tmpfs -x devtmpfs -x squashfs -x overlay", "free -h"}, nil
			},
		},
		{
			Nome: "servicos-falhando", Categoria: config.MCPCategoriaDiagnostico, Nivel: 1, Alvo: "ssh",
			Descricao: "Serviços systemd em estado de falha",
			Timeout:   30 * time.Second,
			comandosSSH: func(map[string]any) ([]string, error) {
				return []string{"systemctl --failed --no-pager"}, nil
			},
		},
		{
			Nome: "status-servico", Categoria: config.MCPCategoriaDiagnostico, Nivel: 1, Alvo: "ssh",
			Descricao: "Estado de um serviço systemd nomeado, sem abrir log",
			Timeout:   30 * time.Second,
			Params: []MCPTemplateParam{
				{Nome: "service", Tipo: "string", Obrigatorio: true, Descricao: "serviço systemd"},
			},
			comandosSSH: func(params map[string]any) ([]string, error) {
				service, err := mcpServiceArg(params, "service", true)
				if err != nil {
					return nil, err
				}
				return []string{"systemctl status " + service + " --no-pager -n 0",
					"systemctl is-active " + service}, nil
			},
		},
		{
			Nome: "logs-recentes", Categoria: config.MCPCategoriaDiagnostico, Nivel: 2, Alvo: "ssh",
			Descricao: "Fim do journal do host ou de uma unidade (leitura sensível)",
			Timeout:   30 * time.Second,
			Params: []MCPTemplateParam{
				{Nome: "unit", Tipo: "string", Descricao: "unidade systemd (opcional)"},
				{Nome: "lines", Tipo: "inteiro", Minimo: 1, Maximo: mcpMaxJournalLines, Padrao: 50, Descricao: "linhas finais"},
				{Nome: "since", Tipo: "string", Descricao: "janela do journal: 15min, 1h, 6h, 24h ou 7d (opcional)"},
				{Nome: "prioridade", Tipo: "string", Descricao: "prioridade mínima: emerg, alert, crit, err, warning, notice, info ou debug (opcional)"},
			},
			comandosSSH: func(params map[string]any) ([]string, error) {
				unit, err := mcpServiceArg(params, "unit", false)
				if err != nil {
					return nil, err
				}
				comando := fmt.Sprintf("journalctl --no-pager -n %d", params["lines"].(int))
				if unit != "" {
					comando += " -u " + unit
				}
				if since, presente := params["since"].(string); presente {
					janela, ok := mcpJournalSince[since]
					if !ok {
						return nil, fmt.Errorf("parâmetro since inválido (use 15min, 1h, 6h, 24h ou 7d)")
					}
					comando += " --since " + janela
				}
				if prioridade, presente := params["prioridade"].(string); presente {
					if !mcpJournalPrioridades[prioridade] {
						return nil, fmt.Errorf("parâmetro prioridade inválido (use emerg, alert, crit, err, warning, notice, info ou debug)")
					}
					comando += " -p " + prioridade
				}
				return []string{comando}, nil
			},
		},
		{
			Nome: "reiniciar-servico", Categoria: config.MCPCategoriaManutencao, Nivel: 3, Alvo: "ssh",
			Descricao: "Reinicia um serviço systemd nomeado e confere is-active depois (escrita aprovada, sem sudo)",
			Timeout:   60 * time.Second,
			Params: []MCPTemplateParam{
				{Nome: "service", Tipo: "string", Obrigatorio: true, Descricao: "serviço systemd"},
			},
			comandosSSH: func(params map[string]any) ([]string, error) {
				service, err := mcpServiceArg(params, "service", true)
				if err != nil {
					return nil, err
				}
				return []string{"systemctl restart " + service, "systemctl is-active " + service}, nil
			},
		},
		// --- Kubernetes ---
		{
			Nome: "saude-deploy", Categoria: config.MCPCategoriaAnalise, Nivel: 1, Alvo: "k8s",
			Descricao: "Saúde de um deployment: estado, réplicas, pods dele e rollout",
			Timeout:   60 * time.Second,
			Params: []MCPTemplateParam{
				{Nome: "deployment", Tipo: "string", Obrigatorio: true, Descricao: "nome do deployment"},
			},
		},
		{
			Nome: "saude-namespace", Categoria: config.MCPCategoriaAnalise, Nivel: 1, Alvo: "k8s",
			Descricao: "Saúde do namespace: pods, deployments, services e events",
			Timeout:   30 * time.Second,
		},
		{
			Nome: "pods-problematicos", Categoria: config.MCPCategoriaDiagnostico, Nivel: 1, Alvo: "k8s",
			Descricao: "Pods problemáticos do namespace (sem Job concluído), restarts e events de CrashLoop",
			Timeout:   30 * time.Second,
		},
		{
			Nome: "logs-pod", Categoria: config.MCPCategoriaDiagnostico, Nivel: 2, Alvo: "k8s",
			Descricao: "Fim do log de um pod (leitura sensível, sanitizado)",
			Timeout:   30 * time.Second,
			Params: []MCPTemplateParam{
				{Nome: "pod", Tipo: "string", Obrigatorio: true, Descricao: "nome do pod"},
				{Nome: "container", Tipo: "string", Descricao: "container (opcional)"},
				{Nome: "lines", Tipo: "inteiro", Minimo: 1, Maximo: mcpK8sMaxLogLines, Padrao: 200, Descricao: "linhas finais"},
				{Nome: "previous", Tipo: "booleano", Descricao: "log da instância anterior do container que crashou (opcional)"},
			},
		},
		{
			Nome: "rollout-restart", Categoria: config.MCPCategoriaImplantacao, Nivel: 3, Alvo: "k8s",
			Descricao: "Rollout restart de um deployment (escrita aprovada)",
			Timeout:   60 * time.Second,
			Params: []MCPTemplateParam{
				{Nome: "deployment", Tipo: "string", Obrigatorio: true, Descricao: "nome do deployment"},
			},
		},
		{
			Nome: "scale-faixa", Categoria: config.MCPCategoriaAtualizacao, Nivel: 3, Alvo: "k8s",
			Descricao: "Escala um deployment dentro da faixa permitida (escrita aprovada)",
			Timeout:   60 * time.Second,
			Params: []MCPTemplateParam{
				{Nome: "deployment", Tipo: "string", Obrigatorio: true, Descricao: "nome do deployment"},
				{Nome: "replicas", Tipo: "inteiro", Obrigatorio: true, Minimo: mcpK8sMinReplicas, Maximo: mcpK8sMaxReplicas, Descricao: "réplicas desejadas"},
			},
		},
		{
			Nome: "aplicar-manifesto-revisado", Categoria: config.MCPCategoriaImplantacao, Nivel: 4, Alvo: "k8s",
			Descricao: "Aplica manifesto revisado pelo nome lógico, com dry-run antes (aprovação reforçada)",
			Timeout:   120 * time.Second,
			Params: []MCPTemplateParam{
				{Nome: "manifesto", Tipo: "string", Obrigatorio: true, Descricao: "nome lógico do manifesto revisado (sem caminho)"},
			},
		},
		{
			Nome: "atualizar-imagem-deploy", Categoria: config.MCPCategoriaAtualizacao, Nivel: 4, Alvo: "k8s",
			Descricao: "Atualiza a imagem de um deployment (um só, não o namespace inteiro), com dry-run e rollout status (aprovação reforçada)",
			Timeout:   120 * time.Second,
			Params: []MCPTemplateParam{
				{Nome: "deployment", Tipo: "string", Obrigatorio: true, Descricao: "nome do deployment"},
				{Nome: "container", Tipo: "string", Obrigatorio: true, Descricao: "nome do container"},
				{Nome: "imagem", Tipo: "string", Obrigatorio: true, Descricao: "imagem:tag nova"},
			},
		},
	}, mcpTemplatesCicd()...)
}

// mcpTemplateAliases mantém nomes antigos aceitos em run_template e na
// política, resolvendo para o nome atual. atualizar-namespace prometia o
// namespace inteiro e atualizava um deployment só; o nome certo é
// atualizar-imagem-deploy. list_templates mostra só o nome atual.
var mcpTemplateAliases = map[string]string{
	"atualizar-namespace": "atualizar-imagem-deploy",
}

// Janelas e prioridades aceitas em logs-recentes: lista fechada, nunca
// texto livre do agente virando argumento do journalctl.
var mcpJournalSince = map[string]string{
	"15min": "-15min", "1h": "-1h", "6h": "-6h", "24h": "-24h", "7d": "-7d",
}

var mcpJournalPrioridades = map[string]bool{
	"emerg": true, "alert": true, "crit": true, "err": true,
	"warning": true, "notice": true, "info": true, "debug": true,
}

func mcpTemplatePorNome(nome string) (MCPTemplate, bool) {
	if atual, ok := mcpTemplateAliases[nome]; ok {
		nome = atual
	}
	for _, template := range MCPTemplates() {
		if template.Nome == nome {
			return template, true
		}
	}
	return MCPTemplate{}, false
}

// validarParamsTemplate confere tipos, obrigatórios e faixas; parâmetro
// desconhecido é negado. Devolve cópia normalizada (inteiros como int).
func validarParamsTemplate(template MCPTemplate, params map[string]any) (map[string]any, error) {
	if params == nil {
		params = map[string]any{}
	}
	conhecidos := map[string]MCPTemplateParam{}
	for _, param := range template.Params {
		conhecidos[param.Nome] = param
	}
	for nome := range params {
		if _, ok := conhecidos[nome]; !ok {
			return nil, fmt.Errorf("parâmetro desconhecido para o template %s: %s", template.Nome, nome)
		}
	}
	normalizados := map[string]any{}
	for _, param := range template.Params {
		valor, presente := params[param.Nome]
		if !presente {
			if param.Obrigatorio {
				return nil, fmt.Errorf("parâmetro obrigatório ausente: %s", param.Nome)
			}
			if param.Tipo == "inteiro" && param.Padrao != 0 {
				normalizados[param.Nome] = param.Padrao
			}
			continue
		}
		switch param.Tipo {
		case "inteiro":
			numero, ok := valor.(float64)
			if !ok || numero != float64(int(numero)) {
				return nil, fmt.Errorf("parâmetro %s deve ser inteiro", param.Nome)
			}
			inteiro := int(numero)
			if inteiro < param.Minimo || inteiro > param.Maximo {
				return nil, fmt.Errorf("parâmetro %s deve ficar entre %d e %d", param.Nome, param.Minimo, param.Maximo)
			}
			normalizados[param.Nome] = inteiro
		case "booleano":
			booleano, ok := valor.(bool)
			if !ok {
				return nil, fmt.Errorf("parâmetro %s deve ser booleano", param.Nome)
			}
			normalizados[param.Nome] = booleano
		case "string":
			texto, ok := valor.(string)
			if !ok || strings.TrimSpace(texto) == "" {
				return nil, fmt.Errorf("parâmetro %s deve ser texto não vazio", param.Nome)
			}
			normalizados[param.Nome] = texto
		}
	}
	return normalizados, nil
}

// templatePermitido aplica nível máximo, lista fechada e categorias da
// política do grupo/namespace.
func templatePermitido(template MCPTemplate, maxLevel int, templates, categories []string) error {
	if template.Nivel > maxLevel {
		return fmt.Errorf("template %s é nível %d e o grupo permite até %d", template.Nome, template.Nivel, maxLevel)
	}
	if len(templates) > 0 && !contemString(templates, template.Nome) &&
		!contemAliasTemplate(templates, template.Nome) {
		return fmt.Errorf("template %s fora da lista do grupo", template.Nome)
	}
	if len(categories) > 0 && !contemString(categories, template.Categoria) {
		return fmt.Errorf("categoria %s fora da política do grupo", template.Categoria)
	}
	return nil
}

// contemAliasTemplate aceita nome antigo na lista da política.
func contemAliasTemplate(lista []string, nomeAtual string) bool {
	for _, item := range lista {
		if mcpTemplateAliases[item] == nomeAtual {
			return true
		}
	}
	return false
}

func contemString(lista []string, valor string) bool {
	for _, item := range lista {
		if item == valor {
			return true
		}
	}
	return false
}

// --- ferramentas list_templates / run_template ---

func (s *MCPServer) ferramentasTemplates() []MCPTool {
	nomes := []string{}
	for _, template := range MCPTemplates() {
		nomes = append(nomes, template.Nome)
	}
	return []MCPTool{
		{
			Name:        "list_templates",
			Description: "Catálogo de templates nomeados (nome, categoria, nível 1-4, alvo ssh/k8s e parâmetros; sem comando interno, IP ou token)",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"alvo":      map[string]any{"type": "string", "enum": []string{"ssh", "k8s", "gitlab", "harbor", "argocd"}},
					"categoria": map[string]any{"type": "string", "enum": []string{"analise", "diagnostico", "implantacao", "atualizacao", "manutencao"}},
				},
			},
			Handler: s.toolListTemplates,
		},
		{
			Name:        "run_template",
			Description: "Executa um template nomeado do catálogo. Alvo ssh: host pelo apelido. Alvo k8s: context+namespace. Alvo gitlab/harbor/argocd: ambiente pelo nome público. Nível 3 exige aprovação fora do canal; nível 4, aprovação reforçada com confirmação exata. Sem comando livre.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"template":  map[string]any{"type": "string", "enum": nomes},
					"host":      map[string]any{"type": "string", "description": "apelido do host (alvo ssh)"},
					"context":   map[string]any{"type": "string", "description": "contexto público (alvo k8s)"},
					"namespace": map[string]any{"type": "string", "description": "namespace permitido (alvo k8s)"},
					"ambiente":  map[string]any{"type": "string", "description": "ambiente CI/CD pelo nome público (alvo gitlab/harbor/argocd)"},
					"params":    map[string]any{"type": "object", "description": "parâmetros tipados do template"},
				},
				"required": []string{"template"},
			},
			Handler: s.toolRunTemplate,
		},
	}
}

func (s *MCPServer) toolListTemplates(args map[string]any) (map[string]any, error) {
	start := time.Now()
	record := mcpAuditRecord{Ferramenta: "list_templates", Acao: "list_templates", Decisao: "negado"}
	if err := checkUnknownArgs(args, "alvo", "categoria"); err != nil {
		record.Detalhe = err.Error()
		s.auditar(record, start)
		return nil, err
	}
	alvo, _ := argString(args, "alvo", false)
	categoria, _ := argString(args, "categoria", false)
	templates := []map[string]any{}
	for _, template := range MCPTemplates() {
		if alvo != "" && template.Alvo != alvo {
			continue
		}
		if categoria != "" && template.Categoria != categoria {
			continue
		}
		params := []map[string]any{}
		for _, param := range template.Params {
			item := map[string]any{
				"nome": param.Nome, "tipo": param.Tipo, "obrigatorio": param.Obrigatorio,
				"descricao": param.Descricao,
			}
			if param.Tipo == "inteiro" {
				item["minimo"], item["maximo"] = param.Minimo, param.Maximo
			}
			params = append(params, item)
		}
		templates = append(templates, map[string]any{
			"template": template.Nome, "descricao": template.Descricao,
			"categoria": template.Categoria, "nivel": template.Nivel,
			"alvo": template.Alvo, "parametros": params,
		})
	}
	record.Decisao = "permitido"
	record.ExitCode = mcpIntPtr(0)
	record.Detalhe = fmt.Sprintf("%d template(s)", len(templates))
	s.auditar(record, start)
	return map[string]any{"templates": templates}, nil
}

func (s *MCPServer) toolRunTemplate(args map[string]any) (map[string]any, error) {
	start := time.Now()
	record := mcpAuditRecord{Ferramenta: "run_template", Decisao: "negado"}
	negar := func(err error) (map[string]any, error) {
		record.Detalhe = err.Error()
		s.auditar(record, start)
		return nil, err
	}
	if err := checkUnknownArgs(args, "template", "host", "context", "namespace", "ambiente", "params"); err != nil {
		return negar(err)
	}
	nome, err := argString(args, "template", true)
	if err != nil {
		return negar(err)
	}
	record.Template, record.Acao = nome, nome
	template, ok := mcpTemplatePorNome(nome)
	if !ok {
		return negar(errors.New("template desconhecido (veja list_templates)"))
	}
	record.Categoria, record.Nivel = template.Categoria, template.Nivel

	paramsBrutos, _ := args["params"].(map[string]any)
	if args["params"] != nil && paramsBrutos == nil {
		return negar(errors.New("params deve ser um objeto"))
	}
	params, err := validarParamsTemplate(template, paramsBrutos)
	if err != nil {
		return negar(err)
	}

	if template.Alvo == "gitlab" || template.Alvo == "harbor" || template.Alvo == "argocd" {
		ambiente, _ := argString(args, "ambiente", false)
		return s.runTemplateCicd(template, ambiente, params, record, start)
	}
	if template.Alvo == "k8s" {
		if s.k8sService == nil {
			return negar(errors.New("kubernetes não configurado neste servidor"))
		}
		contexto, _ := argString(args, "context", false)
		namespace, _ := argString(args, "namespace", false)
		// A execução k8s audita na mesma cadeia, com template/categoria/nível.
		return s.k8sService.runTemplateK8s(context.Background(), template, contexto, namespace, params)
	}
	return s.runTemplateSSH(template, args, params, record, start)
}

func (s *MCPServer) runTemplateSSH(template MCPTemplate, args, params map[string]any, record mcpAuditRecord, start time.Time) (map[string]any, error) {
	negar := func(err error) (map[string]any, error) {
		record.Detalhe = err.Error()
		s.auditar(record, start)
		return nil, err
	}
	hostName, err := argString(args, "host", true)
	if err != nil {
		return negar(err)
	}
	record.Alvo.Host = hostName
	host, mode, visible := s.hostVisivel(hostName)
	if !visible {
		if found := s.cfg.FindHost(hostName); found != nil {
			record.Alvo = s.alvoAudit(*found, mode)
		}
		return negar(errors.New(mcpErroHostIndisponivel))
	}
	record.Alvo = s.alvoAudit(host, mode)
	policy := s.cfg.MCPPolicyForHost(host)
	if err := templatePermitido(template, policy.MaxLevel, policy.Templates, policy.Categories); err != nil {
		return negar(err)
	}
	comandos, err := template.comandosSSH(params)
	if err != nil {
		return negar(err)
	}

	aprovador := ""
	if template.Nivel >= 3 {
		service, _ := params["service"].(string)
		aprovador, err = s.consumirAprovacaoTemplate(hostName, template, service)
		if err != nil {
			return negar(err)
		}
		record.Aprovador = aprovador
	}
	if err := s.auditor.verificar(); err != nil {
		return negar(errors.New("auditoria indisponível; nada foi executado"))
	}

	var secoes []string
	exitCode := 0
	for _, comando := range comandos {
		codigo, saida, runErr := s.executarRemoto(host, comando)
		saida = strings.TrimSpace(s.sanitizarSaida(host, saida))
		if runErr != nil {
			record.Detalhe = s.sanitizarErro(host, runErr)
			record.Decisao = decisaoTemplate(template, aprovador)
			s.auditar(record, start)
			return nil, errors.New(record.Detalhe)
		}
		if codigo != 0 && exitCode == 0 {
			exitCode = codigo
		}
		secoes = append(secoes, saida)
	}
	record.ExitCode = mcpIntPtr(exitCode)
	record.Decisao = decisaoTemplate(template, aprovador)
	s.auditar(record, start)

	payload := map[string]any{
		"host": hostName, "template": template.Nome, "categoria": template.Categoria,
		"nivel": template.Nivel, "exit_code": exitCode,
		"saida": strings.Join(secoes, "\n"), "aviso": mcpAvisoConteudoNaoConfia,
	}
	if aprovador != "" {
		payload["aprovado_por"] = aprovador
	}
	return payload, nil
}

func decisaoTemplate(template MCPTemplate, aprovador string) string {
	if template.Nivel >= 3 {
		return "aprovado por " + aprovador
	}
	return "permitido"
}

// consumirAprovacaoTemplate valida a aprovação de um template: host,
// template (e serviço, quando houver) exatos; nível 4 exige confirmacao
// exata "template:host" (aprovação reforçada). Uso único, 0600, validade
// curta — mesmas travas de consumirAprovacao.
func (s *MCPServer) consumirAprovacaoTemplate(host string, template MCPTemplate, service string) (string, error) {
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
	case approval.Host != host || approval.Template != template.Nome || approval.Service != service:
		return "", errors.New(mcpErroSemAprovacao + " para este host/template")
	case template.Nivel >= 4 && approval.Confirmacao != template.Nome+":"+host:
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

// --- templates Kubernetes ---

var (
	mcpTemplateManifestoRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)
	mcpTemplateImagemRe    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]*:[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
)

// policyTemplateK8s resolve contexto/namespace e o teto efetivo de nível:
// produção sempre até 2, mesmo com max_level maior no arquivo.
func (s *MCPK8sService) policyTemplateK8s(contextName, namespace string) (MCPK8sContextConfig, MCPK8sNamespacePolicy, string, int, bool) {
	cfg, mode, ok := s.policy(contextName, namespace)
	if !ok {
		return cfg, MCPK8sNamespacePolicy{}, "", 0, false
	}
	pol := cfg.Namespaces[namespace]
	maxLevel := pol.MaxLevel
	if maxLevel == 0 {
		if mode == MCPK8sModeReadwriteApproved {
			maxLevel = 3
		} else {
			maxLevel = 2
		}
	}
	if mode != MCPK8sModeReadwriteApproved && maxLevel > 2 {
		maxLevel = 2
	}
	return cfg, pol, mode, maxLevel, true
}

func (s *MCPK8sService) runTemplateK8s(ctx context.Context, template MCPTemplate, contextName, namespace string, params map[string]any) (map[string]any, error) {
	start := s.now()
	rec := MCPK8sAuditRecord{
		Ferramenta: "run_template", Acao: template.Nome,
		Template: template.Nome, Categoria: template.Categoria, Nivel: template.Nivel,
	}
	deny := func(msg string) (map[string]any, error) {
		payload, err := s.finish(ctx, rec, start, "negado", nil, msg, deniedPayload(msg))
		if err != nil {
			return nil, err
		}
		return payload.(map[string]any), nil
	}
	if !mcpK8sContextNameRe.MatchString(contextName) || !validK8sNamespace(namespace) {
		return deny("contexto/namespace não disponível")
	}
	cfg, pol, mode, maxLevel, ok := s.policyTemplateK8s(contextName, namespace)
	rec.Alvo = MCPK8sAuditTarget{Contexto: contextName, Namespace: namespace, Modo: mode}
	if !ok {
		return deny("contexto/namespace não disponível")
	}
	if err := templatePermitido(template, maxLevel, pol.Templates, pol.Categories); err != nil {
		return deny(err.Error())
	}

	// Monta os passos kubectl fixos do template (dry-run antes no nível 4).
	type passo struct {
		args    []string
		escrita bool
	}
	var passos []passo
	nomeAlvo := ""
	switch template.Nome {
	case "saude-deploy":
		deployment := params["deployment"].(string)
		if !validK8sName(deployment) {
			return deny("parâmetro deployment inválido")
		}
		nomeAlvo = deployment
		passos = []passo{
			{args: []string{"get", "deployment/" + deployment, "-n", namespace, "-o", "wide"}},
			{args: []string{"get", "pods", "-n", namespace, "-l", "app=" + deployment, "-o", "wide"}},
			{args: []string{"rollout", "status", "deployment/" + deployment, "-n", namespace, "--timeout=30s"}},
		}
	case "saude-namespace":
		passos = []passo{
			{args: []string{"get", "pods,deployments,services", "-n", namespace, "-o", "wide"}},
			{args: []string{"get", "events", "-n", namespace, "--sort-by=.lastTimestamp"}},
		}
	case "pods-problematicos":
		// phase!=Running marcava Job concluído (Succeeded) como
		// problema; Pending/Failed/Unknown + events de CrashLoop/
		// OOMKilled/BackOff mostram o que importa, com restarts
		// na coluna RESTARTS do -o wide.
		passos = []passo{
			{args: []string{"get", "pods", "-n", namespace,
				"--field-selector=status.phase!=Running,status.phase!=Succeeded", "-o", "wide"}},
			{args: []string{"get", "events", "-n", namespace,
				"--field-selector=reason=CrashLoopBackOff", "--sort-by=.lastTimestamp"}},
			{args: []string{"get", "events", "-n", namespace,
				"--field-selector=reason=OOMKilled", "--sort-by=.lastTimestamp"}},
		}
	case "logs-pod":
		pod := params["pod"].(string)
		if !validK8sName(pod) {
			return deny("parâmetro pod inválido")
		}
		nomeAlvo = pod
		args := []string{"logs", pod, "-n", namespace, "--tail=" + strconv.Itoa(params["lines"].(int))}
		if container, presente := params["container"].(string); presente {
			if !mcpK8sContainerRe.MatchString(container) {
				return deny("parâmetro container inválido")
			}
			args = append(args, "-c", container)
		}
		if previous, _ := params["previous"].(bool); previous {
			args = append(args, "--previous")
		}
		passos = []passo{{args: args}}
	case "rollout-restart":
		deployment := params["deployment"].(string)
		if !validK8sName(deployment) {
			return deny("parâmetro deployment inválido")
		}
		nomeAlvo = deployment
		passos = []passo{
			{args: []string{"rollout", "restart", "deployment/" + deployment, "-n", namespace}, escrita: true},
			{args: []string{"rollout", "status", "deployment/" + deployment, "-n", namespace, "--timeout=60s"}},
		}
	case "scale-faixa":
		deployment := params["deployment"].(string)
		if !validK8sName(deployment) {
			return deny("parâmetro deployment inválido")
		}
		nomeAlvo = deployment
		passos = []passo{
			{args: []string{"scale", "deployment/" + deployment,
				"--replicas=" + strconv.Itoa(params["replicas"].(int)), "-n", namespace}, escrita: true},
			{args: []string{"rollout", "status", "deployment/" + deployment, "-n", namespace, "--timeout=60s"}},
		}
	case "aplicar-manifesto-revisado":
		manifesto := params["manifesto"].(string)
		if !mcpTemplateManifestoRe.MatchString(manifesto) {
			return deny("parâmetro manifesto inválido (nome lógico, sem caminho)")
		}
		if strings.TrimSpace(cfg.ManifestsDir) == "" {
			return deny("contexto sem manifests_dir: template indisponível")
		}
		caminho := filepath.Join(expandHomePath(cfg.ManifestsDir), manifesto+".yaml")
		if _, err := os.Stat(caminho); err != nil {
			return deny("manifesto revisado não encontrado")
		}
		nomeAlvo = manifesto
		passos = []passo{
			{args: []string{"apply", "--dry-run=server", "-f", caminho, "-n", namespace}},
			{args: []string{"apply", "-f", caminho, "-n", namespace}, escrita: true},
			{args: []string{"get", "pods,deployments", "-n", namespace, "-o", "wide"}},
		}
	case "atualizar-imagem-deploy":
		deployment := params["deployment"].(string)
		container := params["container"].(string)
		imagem := params["imagem"].(string)
		if !validK8sName(deployment) || !mcpK8sContainerRe.MatchString(container) ||
			!mcpTemplateImagemRe.MatchString(imagem) || strings.Contains(imagem, "..") {
			return deny("parâmetro de atualização inválido")
		}
		nomeAlvo = deployment
		setImage := []string{"set", "image", "deployment/" + deployment,
			container + "=" + imagem, "-n", namespace}
		passos = []passo{
			{args: append(append([]string{}, setImage...), "--dry-run=server")},
			{args: setImage, escrita: true},
			{args: []string{"rollout", "status", "deployment/" + deployment, "-n", namespace, "--timeout=60s"}},
		}
	default:
		return deny("template desconhecido")
	}
	rec.Alvo.Nome = nomeAlvo

	aprovador := ""
	if template.Nivel >= 3 {
		if mode != MCPK8sModeReadwriteApproved {
			return deny("namespace somente leitura: template de escrita não permitido")
		}
		if strings.TrimSpace(cfg.KubeconfigApproved) == "" {
			return deny("contexto sem kubeconfig de ações aprovadas")
		}
		var err error
		aprovador, err = s.consumeApprovalTemplate(cfg.Name, namespace, template, nomeAlvo, params)
		if err != nil {
			return deny(err.Error())
		}
	}

	var secoes []string
	exitCode := 0
	for _, passo := range passos {
		kubeconfig := cfg.Kubeconfig
		if passo.escrita || template.Nivel >= 4 {
			kubeconfig = cfg.KubeconfigApproved
		}
		out, exit, errPayload := s.runKubectl(ctx, cfg, kubeconfig, passo.args)
		if errPayload != nil {
			decisao := decisaoTemplate(template, aprovador)
			payload, err := s.finish(ctx, rec, start, decisao, exit, "kubectl falhou no template", errPayload)
			if err != nil {
				return nil, err
			}
			return payload.(map[string]any), nil
		}
		if exit != nil {
			exitCode = *exit
		}
		secoes = append(secoes, strings.TrimSpace(out))
	}

	payload := map[string]any{
		"contexto": cfg.Name, "namespace": namespace, "template": template.Nome,
		"categoria": template.Categoria, "nivel": template.Nivel, "exit_code": exitCode,
		"saida": truncateK8sText(sanitizeK8sText(strings.Join(secoes, "\n"), false), s.MaxOutput),
		"aviso": mcpAvisoConteudoNaoConfia,
	}
	if aprovador != "" {
		payload["aprovado_por"] = aprovador
	}
	resultado, err := s.finish(ctx, rec, start, decisaoTemplate(template, aprovador), intPtr(exitCode), "", payload)
	if err != nil {
		return nil, err
	}
	return resultado.(map[string]any), nil
}

// consumeApprovalTemplate valida a aprovação de template k8s: contexto,
// namespace, template e nome exatos (réplicas quando scale); nível 4 exige
// confirmacao exata "template:namespace/nome". Uso único, 0600.
func (s *MCPK8sService) consumeApprovalTemplate(contextName, namespace string, template MCPTemplate, nome string, params map[string]any) (string, error) {
	info, err := os.Stat(s.ApprovalPath)
	if err != nil {
		return "", errors.New("sem aprovação válida fora do canal")
	}
	if info.Mode().Perm()&0o077 != 0 {
		return "", errors.New("arquivo de aprovação com permissão aberta demais (exige 0600)")
	}
	data, err := os.ReadFile(s.ApprovalPath)
	if err != nil {
		return "", errors.New("sem aprovação válida fora do canal")
	}
	var approval mcpK8sApproval
	if err := json.Unmarshal(data, &approval); err != nil {
		return "", errors.New("arquivo de aprovação ilegível")
	}
	if approval.Expires <= s.now().Unix() {
		_ = os.Remove(s.ApprovalPath)
		return "", errors.New("aprovação expirada")
	}
	matches := approval.Context == contextName && approval.Namespace == namespace &&
		approval.Template == template.Nome && approval.Name == nome && approval.ApprovedBy != ""
	if matches && template.Nome == "scale-faixa" {
		replicas := params["replicas"].(int)
		matches = approval.Replicas != nil && *approval.Replicas == replicas
	}
	if !matches {
		return "", errors.New("aprovação não corresponde a este template")
	}
	if template.Nivel >= 4 && approval.Confirmacao != template.Nome+":"+namespace+"/"+nome {
		return "", errors.New("nível 4 exige aprovação reforçada com confirmacao exata")
	}
	claimed := fmt.Sprintf("%s.consumido-%d-%d", s.ApprovalPath, os.Getpid(), s.now().UnixNano())
	if err := os.Rename(s.ApprovalPath, claimed); err != nil {
		return "", errors.New("aprovação já consumida")
	}
	_ = os.Remove(claimed)
	aprovador := sanitizeK8sText(strings.TrimSpace(approval.ApprovedBy), true)
	if len(aprovador) > 64 {
		aprovador = aprovador[:64]
	}
	return aprovador, nil
}

// nomesTemplatesOrdenados ajuda mensagens/testes a listar o catálogo.
func nomesTemplatesOrdenados() []string {
	nomes := []string{}
	for _, template := range MCPTemplates() {
		nomes = append(nomes, template.Nome)
	}
	sort.Strings(nomes)
	return nomes
}
