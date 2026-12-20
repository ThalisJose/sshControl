package cmd

// Camada Kubernetes do `sc mcp`.
//
// Este arquivo NÃO cria o servidor MCP (isso fica em cmd/mcp.go): ele expõe
// as definições das ferramentas k8s_* e handlers puros/testáveis para o
// servidor plugar. Integração mínima no servidor:
//
//	svc, err := NewMCPK8sServiceFromEnv() // política + auditoria + aprovação
//	if err != nil { ... }
//	for _, tool := range MCPK8sTools(svc) {
//		registrar(tool.Name, tool.Description, tool.InputSchema, tool.Handler)
//	}
//
// Ou, se o servidor expuser um registrador compatível, RegisterMCPK8sTools.
//
// Modelo de segurança (resumo; detalhe em k8s/README.md):
//   - Ferramentas fechadas: nenhuma aceita comando, flag ou recurso livre.
//   - Política por contexto/namespace em arquivo próprio (mcp-k8s.yaml):
//     sem política = negado e invisível; namespace de produção é sempre
//     somente leitura, mesmo se o arquivo disser o contrário.
//   - Acesso ao cluster só via kubeconfig dedicado de ServiceAccount
//     readonly por namespace (k8s/rbac.yaml): sem secrets, sem exec, sem
//     port-forward, sem delete. O token nunca é lido por este processo —
//     só o caminho do kubeconfig é passado ao kubectl, e nem o caminho nem
//     o endereço do servidor aparecem em respostas, erros ou auditoria.
//   - kubectl é executado sem shell, com argumentos estruturados e
//     validados por regex/allowlist (recurso, namespace, nome, container).
//   - Escrita só em k8s_approved_action: ações nomeadas (rollout-restart,
//     scale), kubeconfig aprovado separado e aprovação humana fora do
//     canal MCP, de uso único, com validade curta.
//   - Toda chamada (permitida ou negada) gera registro de auditoria JSONL
//     encadeado por hash, no mesmo formato do restante do `sc mcp`.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"
)

// Modos de política por namespace.
const (
	// MCPK8sModeReadonly permite apenas leitura (get/logs/describe).
	MCPK8sModeReadonly = "readonly"
	// MCPK8sModeReadwriteApproved permite leitura e k8s_approved_action
	// com aprovação fora do canal. Nunca vale em namespace de produção.
	MCPK8sModeReadwriteApproved = "readwrite-approved"
)

const (
	mcpK8sDefaultMaxOutput = 32 * 1024 // bytes por resposta de ferramenta
	mcpK8sMaxLogLines      = 1000
	mcpK8sDefaultLogLines  = 200
	mcpK8sMinReplicas      = 1
	mcpK8sMaxReplicas      = 20
)

// MCPK8sNamespacePolicy é a política de um namespace dentro de um contexto.
type MCPK8sNamespacePolicy struct {
	Mode string `yaml:"mode"`
	// MaxLevel é o teto de nível de template do namespace (1-4). Zero usa
	// o padrão do modo: readonly até 2, readwrite-approved até 3. Nível 4
	// só com max_level: 4 explícito, nunca em produção.
	MaxLevel   int      `yaml:"max_level,omitempty"`
	Templates  []string `yaml:"templates,omitempty"`
	Categories []string `yaml:"categories,omitempty"`
}

// MCPK8sContextConfig liga um nome público de contexto (o único dado que o
// agente vê) ao kubeconfig dedicado e aos namespaces permitidos. O endereço
// do servidor e o token vivem só dentro do kubeconfig, nunca aqui.
type MCPK8sContextConfig struct {
	Name string `yaml:"name"`
	// Kubeconfig é o arquivo dedicado da ServiceAccount readonly (0600).
	Kubeconfig string `yaml:"kubeconfig"`
	// KubeconfigApproved, opcional, é o arquivo dedicado da ServiceAccount
	// das ações aprovadas (k8s/approved-actions.yaml). Sem ele,
	// k8s_approved_action é sempre negado (fail closed).
	KubeconfigApproved string `yaml:"kubeconfig_approved,omitempty"`
	// KubectlContext, opcional, é o nome do contexto dentro do kubeconfig.
	KubectlContext string                           `yaml:"kubectl_context,omitempty"`
	Namespaces     map[string]MCPK8sNamespacePolicy `yaml:"namespaces"`
	// ManifestsDir é a pasta local dos manifestos revisados que o template
	// aplicar-manifesto-revisado pode aplicar pelo nome lógico (<nome>.yaml).
	// Sem ela, esse template é sempre negado. O caminho nunca é exposto.
	ManifestsDir string `yaml:"manifests_dir,omitempty"`
}

// MCPK8sConfig é o arquivo de política (padrão ~/.sshControl/mcp-k8s.yaml).
type MCPK8sConfig struct {
	Contexts []MCPK8sContextConfig `yaml:"contexts"`
}

// MCPK8sRunner executa o kubectl com argumentos estruturados. A interface
// existe para os handlers serem testáveis sem cluster.
type MCPK8sRunner interface {
	Run(ctx context.Context, kubeconfig, kubectlContext string, args []string) ([]byte, error)
}

// MCPK8sRunError carrega o exit code e o stderr (ainda não sanitizado) do
// kubectl. Quem chama deve sanitizar antes de expor qualquer parte dele.
type MCPK8sRunError struct {
	ExitCode int
	Stderr   string
}

func (e *MCPK8sRunError) Error() string {
	return fmt.Sprintf("kubectl saiu com código %d", e.ExitCode)
}

// MCPK8sKubectlRunner é o runner real: exec sem shell, timeout, saída
// limitada e ambiente sem KUBECONFIG herdado (vale só o dedicado).
type MCPK8sKubectlRunner struct {
	KubectlPath string        // padrão: "kubectl" do PATH
	Timeout     time.Duration // padrão: 30s
	MaxOutput   int           // padrão: 256 KiB brutos antes de sanitizar
}

func (r *MCPK8sKubectlRunner) Run(ctx context.Context, kubeconfig, kubectlContext string, args []string) ([]byte, error) {
	path := r.KubectlPath
	if path == "" {
		path = "kubectl"
	}
	timeout := r.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	maxOutput := r.MaxOutput
	if maxOutput <= 0 {
		maxOutput = 256 * 1024
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	full := []string{"--kubeconfig=" + kubeconfig}
	if kubectlContext != "" {
		full = append(full, "--context="+kubectlContext)
	}
	full = append(full, args...)

	cmd := exec.CommandContext(ctx, path, full...)
	cmd.Env = mcpK8sChildEnv()
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &limitedWriter{buf: &stdout, limit: maxOutput}
	cmd.Stderr = &limitedWriter{buf: &stderr, limit: 8 * 1024}
	if err := cmd.Run(); err != nil {
		exit := -1
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			exit = exitErr.ExitCode()
		}
		if ctx.Err() != nil {
			return stdout.Bytes(), &MCPK8sRunError{ExitCode: exit, Stderr: "tempo limite excedido ao falar com o cluster"}
		}
		return stdout.Bytes(), &MCPK8sRunError{ExitCode: exit, Stderr: stderr.String()}
	}
	return stdout.Bytes(), nil
}

type limitedWriter struct {
	buf   *bytes.Buffer
	limit int
}

func (w *limitedWriter) Write(p []byte) (int, error) {
	if remaining := w.limit - w.buf.Len(); remaining > 0 {
		if len(p) > remaining {
			w.buf.Write(p[:remaining])
		} else {
			w.buf.Write(p)
		}
	}
	return len(p), nil // descarta o excedente sem quebrar o processo filho
}

// mcpK8sChildEnv remove KUBECONFIG herdado para o kubectl nunca cair no
// kubeconfig pessoal do operador por acidente.
func mcpK8sChildEnv() []string {
	env := os.Environ()
	out := env[:0]
	for _, kv := range env {
		if strings.HasPrefix(kv, "KUBECONFIG=") {
			continue
		}
		out = append(out, kv)
	}
	return out
}

// MCPK8sAuditRecord é um registro de auditoria, no mesmo formato JSONL
// encadeado das demais ferramentas do `sc mcp`. O alvo guarda só nomes
// públicos (contexto/namespace/recurso/nome): nunca servidor, token,
// caminho de kubeconfig ou IP do cluster.
type MCPK8sAuditRecord struct {
	TS         string            `json:"ts"`
	Origem     MCPK8sAuditOrigin `json:"origem"`
	Task       string            `json:"task"`
	LLM        string            `json:"llm"`
	Ferramenta string            `json:"ferramenta"`
	Alvo       MCPK8sAuditTarget `json:"alvo"`
	Acao       string            `json:"acao"`
	Template   string            `json:"template,omitempty"`
	Categoria  string            `json:"categoria,omitempty"`
	Nivel      int               `json:"nivel,omitempty"`
	Decisao    string            `json:"decisao"` // permitido | negado | aprovado por <nome>
	ExitCode   *int              `json:"exit_code"`
	DuracaoMs  int64             `json:"duracao_ms"`
	Detalhe    string            `json:"detalhe,omitempty"`
	PrevHash   string            `json:"prev_hash"`
	Hash       string            `json:"hash"`
}

// MCPK8sAuditOrigin identifica quem chamou (processo local, não o agente).
type MCPK8sAuditOrigin struct {
	Processo string `json:"processo"`
	Usuario  string `json:"usuario"`
	Maquina  string `json:"maquina"`
	IPOrigem string `json:"ip_origem"`
}

// MCPK8sAuditTarget identifica o alvo só por nomes públicos.
type MCPK8sAuditTarget struct {
	Contexto  string `json:"contexto,omitempty"`
	Namespace string `json:"namespace,omitempty"`
	Recurso   string `json:"recurso,omitempty"`
	Nome      string `json:"nome,omitempty"`
	Modo      string `json:"modo,omitempty"`
}

// MCPK8sAuditor recebe um registro por chamada de ferramenta. O servidor
// MCP pode injetar o auditor compartilhado com as ferramentas SSH; se ele
// já grava o JSONL encadeado, basta adaptar esta interface de um método.
type MCPK8sAuditor interface {
	AuditK8s(ctx context.Context, rec MCPK8sAuditRecord) error
}

// MCPK8sJSONLAuditor grava o JSONL encadeado por hash:
// hash = sha256(prev_hash + JSON canônico do registro sem o campo hash),
// com prev_hash "GENESIS" no primeiro registro — mesmo esquema do
// protótipo e das demais ferramentas. Arquivo 0600, diretório 0700.
// Pressupõe um único processo escritor (o servidor `sc mcp`).
type MCPK8sJSONLAuditor struct {
	Path string
	Task string
	LLM  string
	mu   sync.Mutex
}

// MCPK8sAuditHash calcula o hash encadeado de um registro (para o servidor
// e para quem for verificar a cadeia depois).
func MCPK8sAuditHash(rec MCPK8sAuditRecord) (string, error) {
	rec.Hash = ""
	raw, err := json.Marshal(rec)
	if err != nil {
		return "", err
	}
	var canonical map[string]any
	if err := json.Unmarshal(raw, &canonical); err != nil {
		return "", err
	}
	delete(canonical, "hash")
	encoded, err := json.Marshal(canonical) // encoding/json ordena as chaves
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(append([]byte(rec.PrevHash), encoded...))
	return hex.EncodeToString(sum[:]), nil
}

func (a *MCPK8sJSONLAuditor) AuditK8s(_ context.Context, rec MCPK8sAuditRecord) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.Path == "" {
		return errors.New("auditoria k8s sem caminho configurado")
	}
	if rec.TS == "" {
		rec.TS = time.Now().UTC().Format(time.RFC3339Nano)
	}
	if rec.Task == "" {
		rec.Task = a.Task
	}
	if rec.LLM == "" {
		rec.LLM = a.LLM
	}
	if rec.Origem.Processo == "" {
		hostname, _ := os.Hostname()
		username := ""
		if u, err := user.Current(); err == nil {
			username = u.Username
		}
		rec.Origem = MCPK8sAuditOrigin{
			Processo: fmt.Sprintf("sc-mcp pid=%d", os.Getpid()),
			Usuario:  username,
			Maquina:  hostname,
			IPOrigem: "127.0.0.1",
		}
	}
	if err := os.MkdirAll(filepath.Dir(a.Path), 0o700); err != nil {
		return fmt.Errorf("criar diretório de auditoria: %w", err)
	}
	prev, err := mcpK8sLastAuditHash(a.Path)
	if err != nil {
		return err
	}
	rec.PrevHash = prev
	hash, err := MCPK8sAuditHash(rec)
	if err != nil {
		return err
	}
	rec.Hash = hash
	line, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(a.Path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("abrir auditoria: %w", err)
	}
	defer f.Close()
	if err := f.Chmod(0o600); err != nil {
		return err
	}
	if _, err := f.Write(append(line, '\n')); err != nil {
		return err
	}
	return f.Sync()
}

func mcpK8sLastAuditHash(path string) (string, error) {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return "GENESIS", nil
	}
	if err != nil {
		return "", err
	}
	defer f.Close()
	data, err := io.ReadAll(f)
	if err != nil {
		return "", err
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		if strings.TrimSpace(lines[i]) == "" {
			continue
		}
		var last struct {
			Hash string `json:"hash"`
		}
		if err := json.Unmarshal([]byte(lines[i]), &last); err != nil || last.Hash == "" {
			// Cadeia ilegível: falhar fechado em vez de reiniciar do GENESIS.
			return "", errors.New("auditoria existente ilegível; recusando gravar por cima")
		}
		return last.Hash, nil
	}
	return "GENESIS", nil
}

// MCPK8sService concentra política, runner, auditoria e aprovação.
// Auditor nil desliga a auditoria — só para testes; o servidor deve sempre
// injetar um auditor (NewMCPK8sServiceFromEnv já faz isso).
type MCPK8sService struct {
	Config       MCPK8sConfig
	Runner       MCPK8sRunner
	Auditor      MCPK8sAuditor
	ApprovalPath string
	MaxOutput    int // bytes por resposta; padrão 32 KiB
	now          func() time.Time
}

// NewMCPK8sService monta o serviço com padrões seguros.
func NewMCPK8sService(cfg MCPK8sConfig, runner MCPK8sRunner, auditor MCPK8sAuditor, approvalPath string) *MCPK8sService {
	if runner == nil {
		runner = &MCPK8sKubectlRunner{}
	}
	if approvalPath == "" {
		approvalPath = MCPK8sDefaultApprovalPath()
	}
	return &MCPK8sService{
		Config: cfg, Runner: runner, Auditor: auditor,
		ApprovalPath: approvalPath, MaxOutput: mcpK8sDefaultMaxOutput,
		now: time.Now,
	}
}

// NewMCPK8sServiceFromEnv é o caminho de um passo para o servidor MCP:
// lê a política de SC_MCP_K8S_CONFIG (padrão ~/.sshControl/mcp-k8s.yaml),
// auditoria em SC_MCP_AUDIT_LOG (padrão ~/.sshControl/mcp-audit.log),
// aprovação em SC_MCP_APPROVAL_FILE (padrão ~/.sshControl/mcp-approval.json)
// e task/llm de SC_MCP_TASK/SC_MCP_LLM. Arquivo de política ausente não é
// erro: o serviço sobe sem nenhum contexto (tudo negado) para as demais
// ferramentas do servidor funcionarem. Arquivo malformado é erro.
func NewMCPK8sServiceFromEnv() (*MCPK8sService, error) {
	cfg, err := LoadMCPK8sConfig(MCPK8sDefaultConfigPath())
	if errors.Is(err, os.ErrNotExist) {
		cfg = MCPK8sConfig{}
	} else if err != nil {
		return nil, err
	}
	auditor := &MCPK8sJSONLAuditor{
		Path: envOr("SC_MCP_AUDIT_LOG", filepath.Join(mcpK8sHomeDir(), ".sshControl", "mcp-audit.log")),
		Task: envOr("SC_MCP_TASK", "sem-task"),
		LLM:  envOr("SC_MCP_LLM", "agent-desconhecido"),
	}
	return NewMCPK8sService(cfg, nil, auditor, MCPK8sDefaultApprovalPath()), nil
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func mcpK8sHomeDir() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return "."
	}
	return home
}

// MCPK8sDefaultConfigPath resolve SC_MCP_K8S_CONFIG ou o padrão.
func MCPK8sDefaultConfigPath() string {
	return envOr("SC_MCP_K8S_CONFIG", filepath.Join(mcpK8sHomeDir(), ".sshControl", "mcp-k8s.yaml"))
}

// MCPK8sDefaultApprovalPath resolve SC_MCP_APPROVAL_FILE ou o padrão. É o
// mesmo arquivo de aprovação fora do canal das ferramentas SSH.
func MCPK8sDefaultApprovalPath() string {
	return envOr("SC_MCP_APPROVAL_FILE", filepath.Join(mcpK8sHomeDir(), ".sshControl", "mcp-approval.json"))
}

// LoadMCPK8sConfig lê e valida a política. Chaves desconhecidas são erro
// (typo em modo/namespace não pode virar permissão silenciosa).
func LoadMCPK8sConfig(path string) (MCPK8sConfig, error) {
	var cfg MCPK8sConfig
	f, err := os.Open(expandHomePath(path))
	if err != nil {
		return cfg, err
	}
	defer f.Close()
	dec := yaml.NewDecoder(f)
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil {
		return cfg, fmt.Errorf("parsear política k8s: %w", err)
	}
	if err := cfg.Validate(); err != nil {
		return cfg, err
	}
	for i := range cfg.Contexts {
		cfg.Contexts[i].Kubeconfig = expandHomePath(cfg.Contexts[i].Kubeconfig)
		cfg.Contexts[i].KubeconfigApproved = expandHomePath(cfg.Contexts[i].KubeconfigApproved)
	}
	return cfg, nil
}

// Validate confere a política inteira: nomes únicos e válidos, kubeconfig
// presente, namespaces válidos e modos conhecidos.
func (c MCPK8sConfig) Validate() error {
	seen := map[string]bool{}
	for _, ctx := range c.Contexts {
		if !mcpK8sContextNameRe.MatchString(ctx.Name) {
			return fmt.Errorf("contexto k8s com nome inválido: %q", ctx.Name)
		}
		if seen[ctx.Name] {
			return fmt.Errorf("contexto k8s duplicado: %q", ctx.Name)
		}
		seen[ctx.Name] = true
		if strings.TrimSpace(ctx.Kubeconfig) == "" {
			return fmt.Errorf("contexto %q sem kubeconfig dedicado", ctx.Name)
		}
		if ctx.KubectlContext != "" && !mcpK8sContextNameRe.MatchString(ctx.KubectlContext) {
			return fmt.Errorf("contexto %q com kubectl_context inválido", ctx.Name)
		}
		if len(ctx.Namespaces) == 0 {
			return fmt.Errorf("contexto %q sem namespaces: sem política ele seria invisível; remova-o ou declare os namespaces", ctx.Name)
		}
		for ns, pol := range ctx.Namespaces {
			if !validK8sNamespace(ns) {
				return fmt.Errorf("contexto %q com namespace inválido: %q", ctx.Name, ns)
			}
			if pol.Mode != MCPK8sModeReadonly && pol.Mode != MCPK8sModeReadwriteApproved {
				return fmt.Errorf("contexto %q namespace %q com modo desconhecido %q (use %q ou %q)",
					ctx.Name, ns, pol.Mode, MCPK8sModeReadonly, MCPK8sModeReadwriteApproved)
			}
			if pol.MaxLevel < 0 || pol.MaxLevel > 4 {
				return fmt.Errorf("contexto %q namespace %q com max_level inválido %d (use 1 a 4)", ctx.Name, ns, pol.MaxLevel)
			}
			for _, categoria := range pol.Categories {
				switch categoria {
				case "analise", "diagnostico", "implantacao", "atualizacao", "manutencao":
				default:
					return fmt.Errorf("contexto %q namespace %q com categoria desconhecida %q", ctx.Name, ns, categoria)
				}
			}
		}
	}
	return nil
}

func expandHomePath(path string) string {
	if path == "~" {
		return mcpK8sHomeDir()
	}
	if strings.HasPrefix(path, "~/") {
		return filepath.Join(mcpK8sHomeDir(), path[2:])
	}
	return path
}

// --- validação de argumentos (ferramentas fechadas) ---

var (
	mcpK8sContextNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$`)
	mcpK8sNamespaceRe   = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`)
	mcpK8sNameRe        = regexp.MustCompile(`^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$`)
	mcpK8sContainerRe   = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`)
)

// Recursos que o RBAC readonly expõe. Secrets/configmaps/exec/port-forward
// não existem aqui de propósito — nem como opção.
var mcpK8sResources = map[string]string{
	"pod": "pods", "pods": "pods",
	"service": "services", "services": "services", "svc": "services",
	"event": "events", "events": "events", "ev": "events",
	"deployment": "deployments", "deployments": "deployments", "deploy": "deployments",
}

func validK8sNamespace(ns string) bool {
	return len(ns) <= 63 && mcpK8sNamespaceRe.MatchString(ns)
}

func validK8sName(name string) bool {
	return len(name) <= 253 && !strings.Contains(name, "..") && mcpK8sNameRe.MatchString(name)
}

// Namespaces com estes nomes são produção por definição: teto readonly,
// mesmo que a política peça readwrite-approved.
var mcpK8sProductionNamespaces = map[string]bool{
	"producao": true, "produção": true, "production": true, "prod": true,
}

func effectiveK8sMode(namespace, mode string) string {
	if mcpK8sProductionNamespaces[namespace] {
		return MCPK8sModeReadonly
	}
	return mode
}

// policy resolve contexto+namespace. ok=false cobre contexto desconhecido,
// namespace sem política e modo inválido — para o agente, tudo é o mesmo
// "não disponível" (não vaza o que existe fora da política).
func (s *MCPK8sService) policy(contextName, namespace string) (MCPK8sContextConfig, string, bool) {
	for _, ctx := range s.Config.Contexts {
		if ctx.Name != contextName {
			continue
		}
		pol, ok := ctx.Namespaces[namespace]
		if !ok {
			return ctx, "", false
		}
		if pol.Mode != MCPK8sModeReadonly && pol.Mode != MCPK8sModeReadwriteApproved {
			return ctx, "", false
		}
		return ctx, effectiveK8sMode(namespace, pol.Mode), true
	}
	return MCPK8sContextConfig{}, "", false
}

func checkUnknownArgs(args map[string]any, allowed ...string) error {
	allowedSet := map[string]bool{}
	for _, a := range allowed {
		allowedSet[a] = true
	}
	for key := range args {
		if !allowedSet[key] {
			return fmt.Errorf("argumento desconhecido: %s", key)
		}
	}
	return nil
}

func argString(args map[string]any, key string, required bool) (string, error) {
	v, ok := args[key]
	if !ok || v == nil {
		if required {
			return "", fmt.Errorf("argumento obrigatório ausente: %s", key)
		}
		return "", nil
	}
	s, ok := v.(string)
	if !ok {
		return "", fmt.Errorf("argumento %s deve ser texto", key)
	}
	return strings.TrimSpace(s), nil
}

func argInt(args map[string]any, key string) (int, bool, error) {
	v, ok := args[key]
	if !ok || v == nil {
		return 0, false, nil
	}
	switch n := v.(type) {
	case float64:
		if n != float64(int(n)) {
			return 0, false, fmt.Errorf("argumento %s deve ser inteiro", key)
		}
		return int(n), true, nil
	case int:
		return n, true, nil
	case int64:
		return int(n), true, nil
	case json.Number:
		parsed, err := n.Int64()
		if err != nil {
			return 0, false, fmt.Errorf("argumento %s deve ser inteiro", key)
		}
		return int(parsed), true, nil
	default:
		return 0, false, fmt.Errorf("argumento %s deve ser inteiro", key)
	}
}

func argBool(args map[string]any, key string) (bool, error) {
	v, ok := args[key]
	if !ok || v == nil {
		return false, nil
	}
	b, ok := v.(bool)
	if !ok {
		return false, fmt.Errorf("argumento %s deve ser booleano", key)
	}
	return b, nil
}

// --- sanitização de saída ---

var (
	mcpK8sJWTRe       = regexp.MustCompile(`eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}`)
	mcpK8sBearerRe    = regexp.MustCompile(`(?i)\bBearer\s+[A-Za-z0-9._~+/=-]+`)
	mcpK8sKVRe        = regexp.MustCompile(`(?i)\b(token|password|passwd|pwd|secret|api[_-]?key|access[_-]?key|client[_-]?secret|authorization)(\s*[:=]\s*)("[^"]*"|'[^']*'|\S+)`)
	mcpK8sURLCredRe   = regexp.MustCompile(`(https?://)[^/@\s:]+:[^/@\s]+@`)
	mcpK8sURLRe       = regexp.MustCompile(`https?://\S+`)
	mcpK8sANSIRe      = regexp.MustCompile("\x1b\\[[0-9;]*[A-Za-z]")
	mcpK8sPrivKeyRe   = regexp.MustCompile(`(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----`)
	mcpK8sSensitiveRe = regexp.MustCompile(`(?i)(token|password|passwd|secret|api[_-]?key|access[_-]?key|credential|authorization)`)
)

// sanitizeK8sText remove segredos óbvios e caracteres de controle. Com
// strict=true (erros do kubectl) também remove qualquer URL, porque o
// endereço do servidor não é assunto do agente.
func sanitizeK8sText(text string, strict bool) string {
	text = mcpK8sANSIRe.ReplaceAllString(text, "")
	text = mcpK8sPrivKeyRe.ReplaceAllString(text, "[chave privada omitida]")
	text = mcpK8sJWTRe.ReplaceAllString(text, "[token omitido]")
	text = mcpK8sBearerRe.ReplaceAllString(text, "Bearer [omitido]")
	text = mcpK8sKVRe.ReplaceAllString(text, "$1$2[omitido]")
	text = mcpK8sURLCredRe.ReplaceAllString(text, "$1[omitido]@")
	if strict {
		text = mcpK8sURLRe.ReplaceAllString(text, "[url omitida]")
	}
	var b strings.Builder
	for _, r := range text {
		if r == '\n' || r == '\t' || r >= 0x20 {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func truncateK8sText(text string, max int) string {
	if max <= 0 {
		max = mcpK8sDefaultMaxOutput
	}
	if len(text) <= max {
		return text
	}
	cut := strings.ToValidUTF8(text[:max], "")
	return cut + "\n[truncado pelo sc mcp]"
}

// sanitizeK8sJSONValue limpa o JSON do `kubectl get`: fora managedFields,
// anotação last-applied-configuration, valores de env sensíveis e qualquer
// chave com cara de segredo. Referências (valueFrom) ficam: são nomes, não
// valores.
func sanitizeK8sJSONValue(v any) any {
	switch value := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(value))
		envName, _ := value["name"].(string)
		for key, item := range value {
			if key == "managedFields" || key == "kubectl.kubernetes.io/last-applied-configuration" {
				continue
			}
			if mcpK8sSensitiveRe.MatchString(key) && key != "secretKeyRef" {
				out[key] = "[omitido]"
				continue
			}
			if key == "value" && envName != "" && mcpK8sSensitiveRe.MatchString(envName) {
				out[key] = "[omitido]"
				continue
			}
			out[key] = sanitizeK8sJSONValue(item)
		}
		return out
	case []any:
		out := make([]any, len(value))
		for i, item := range value {
			out[i] = sanitizeK8sJSONValue(item)
		}
		return out
	case string:
		return sanitizeK8sText(value, false)
	default:
		return v
	}
}

// sortedKeys ajuda respostas determinísticas (e testes estáveis).
func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// --- handlers ---
//
// Convenção de retorno (igual às demais ferramentas): negação de política
// ou argumento inválido volta como {"erro": "..."} com erro nil — é
// resultado da ferramenta, não falha do servidor. Erro não-nil só quando
// a auditoria falha (fail closed: sem registro, sem resposta).

func (s *MCPK8sService) finish(ctx context.Context, rec MCPK8sAuditRecord, start time.Time, decisao string, exitCode *int, detalhe string, payload any) (any, error) {
	rec.Decisao = decisao
	rec.ExitCode = exitCode
	rec.Detalhe = sanitizeK8sText(detalhe, true)
	rec.DuracaoMs = s.now().Sub(start).Milliseconds()
	if s.Auditor != nil {
		if err := s.Auditor.AuditK8s(ctx, rec); err != nil {
			return nil, fmt.Errorf("auditoria k8s falhou, resposta retida: %w", err)
		}
	}
	return payload, nil
}

func deniedPayload(msg string) map[string]any {
	return map[string]any{"erro": msg}
}

func intPtr(n int) *int { return &n }

// runKubectl executa e devolve saída sanitizada/truncada ou payload de erro
// já sanitizado (sem URL do servidor, sem caminho de kubeconfig, sem token).
func (s *MCPK8sService) runKubectl(ctx context.Context, cfg MCPK8sContextConfig, kubeconfig string, args []string) (string, *int, map[string]any) {
	out, err := s.Runner.Run(ctx, kubeconfig, cfg.KubectlContext, args)
	if err != nil {
		exit := -1
		detail := err.Error()
		var runErr *MCPK8sRunError
		if errors.As(err, &runErr) {
			exit = runErr.ExitCode
			if strings.TrimSpace(runErr.Stderr) != "" {
				detail = runErr.Stderr
			}
		}
		detail = strings.ReplaceAll(detail, kubeconfig, "[kubeconfig omitido]")
		detail = truncateK8sText(sanitizeK8sText(strings.TrimSpace(detail), true), 1024)
		if detail == "" {
			detail = "falha ao falar com o cluster"
		}
		return "", intPtr(exit), deniedPayload(detail)
	}
	return string(out), intPtr(0), nil
}

// parseTarget valida contexto/namespace/recurso/nome comuns às leituras.
func (s *MCPK8sService) parseTarget(args map[string]any, nameRequired bool) (cfg MCPK8sContextConfig, mode, namespace, resource, name string, err error) {
	contextName, err := argString(args, "context", true)
	if err != nil {
		return cfg, "", "", "", "", err
	}
	if !mcpK8sContextNameRe.MatchString(contextName) {
		return cfg, "", "", "", "", errors.New("contexto inválido")
	}
	namespace, err = argString(args, "namespace", true)
	if err != nil {
		return cfg, "", "", "", "", err
	}
	if !validK8sNamespace(namespace) {
		return cfg, "", "", "", "", errors.New("namespace inválido")
	}
	rawResource, err := argString(args, "resource", true)
	if err != nil {
		return cfg, "", "", "", "", err
	}
	resource, ok := mcpK8sResources[strings.ToLower(rawResource)]
	if !ok {
		return cfg, "", "", "", "", fmt.Errorf("recurso fora da allowlist: %s (permitidos: pods, services, events, deployments)", rawResource)
	}
	name, err = argString(args, "name", nameRequired)
	if err != nil {
		return cfg, "", "", "", "", err
	}
	if name != "" && !validK8sName(name) {
		return cfg, "", "", "", "", errors.New("nome inválido")
	}
	cfg, mode, ok = s.policy(contextName, namespace)
	if !ok {
		return cfg, "", namespace, resource, name, errors.New("contexto/namespace não disponível")
	}
	return cfg, mode, namespace, resource, name, nil
}

func auditTarget(args map[string]any, resource, name, mode string) MCPK8sAuditTarget {
	contextName, _ := argString(args, "context", false)
	namespace, _ := argString(args, "namespace", false)
	// Só nomes que passam na validação entram no registro; o resto vira
	// vazio para argumento hostil não poluir (nem vazar pela) auditoria.
	if !mcpK8sContextNameRe.MatchString(contextName) {
		contextName = ""
	}
	if !validK8sNamespace(namespace) {
		namespace = ""
	}
	if name != "" && !validK8sName(name) {
		name = ""
	}
	return MCPK8sAuditTarget{Contexto: contextName, Namespace: namespace, Recurso: resource, Nome: name, Modo: mode}
}

// HandleK8sListContexts lista só nomes públicos: contexto, namespaces
// permitidos e modo efetivo. Sem servidor, usuário, token ou caminho.
func (s *MCPK8sService) HandleK8sListContexts(ctx context.Context, args map[string]any) (any, error) {
	start := s.now()
	rec := MCPK8sAuditRecord{Ferramenta: "k8s_list_contexts", Acao: "list_contexts"}
	if err := checkUnknownArgs(args); err != nil {
		return s.finish(ctx, rec, start, "negado", nil, err.Error(), deniedPayload(err.Error()))
	}
	contexts := []map[string]any{}
	for _, cfg := range s.Config.Contexts {
		namespaces := []map[string]any{}
		for _, ns := range sortedKeys(cfg.Namespaces) {
			pol := cfg.Namespaces[ns]
			if pol.Mode != MCPK8sModeReadonly && pol.Mode != MCPK8sModeReadwriteApproved {
				continue
			}
			namespaces = append(namespaces, map[string]any{
				"namespace": ns, "modo": effectiveK8sMode(ns, pol.Mode),
			})
		}
		if len(namespaces) == 0 {
			continue // sem política válida = invisível
		}
		contexts = append(contexts, map[string]any{"contexto": cfg.Name, "namespaces": namespaces})
	}
	sort.Slice(contexts, func(i, j int) bool {
		return contexts[i]["contexto"].(string) < contexts[j]["contexto"].(string)
	})
	return s.finish(ctx, rec, start, "permitido", intPtr(0), "", map[string]any{"contextos": contexts})
}

// HandleK8sGet lê pods/services/events/deployments (lista ou um nome),
// com JSON sanitizado e truncado.
func (s *MCPK8sService) HandleK8sGet(ctx context.Context, args map[string]any) (any, error) {
	start := s.now()
	rec := MCPK8sAuditRecord{Ferramenta: "k8s_get", Acao: "get"}
	if err := checkUnknownArgs(args, "context", "namespace", "resource", "name"); err != nil {
		return s.finish(ctx, rec, start, "negado", nil, err.Error(), deniedPayload(err.Error()))
	}
	cfg, mode, namespace, resource, name, err := s.parseTarget(args, false)
	rec.Alvo = auditTarget(args, resource, name, mode)
	if err != nil {
		return s.finish(ctx, rec, start, "negado", nil, err.Error(), deniedPayload(err.Error()))
	}
	kubectlArgs := []string{"get", resource}
	if name != "" {
		kubectlArgs = append(kubectlArgs, name)
	}
	kubectlArgs = append(kubectlArgs, "-n", namespace, "-o", "json")
	out, exit, errPayload := s.runKubectl(ctx, cfg, cfg.Kubeconfig, kubectlArgs)
	if errPayload != nil {
		return s.finish(ctx, rec, start, "permitido", exit, "kubectl falhou", errPayload)
	}
	var parsed any
	if jsonErr := json.Unmarshal([]byte(out), &parsed); jsonErr == nil {
		encoded, marshalErr := json.MarshalIndent(sanitizeK8sJSONValue(parsed), "", "  ")
		if marshalErr == nil {
			out = string(encoded)
		}
	} else {
		out = sanitizeK8sText(out, false)
	}
	payload := map[string]any{
		"contexto": cfg.Name, "namespace": namespace, "recurso": resource,
		"saida": truncateK8sText(out, s.MaxOutput),
	}
	if name != "" {
		payload["nome"] = name
	}
	return s.finish(ctx, rec, start, "permitido", exit, "", payload)
}

// HandleK8sLogs lê o fim do log de um pod, sanitizado e truncado.
func (s *MCPK8sService) HandleK8sLogs(ctx context.Context, args map[string]any) (any, error) {
	start := s.now()
	rec := MCPK8sAuditRecord{Ferramenta: "k8s_logs", Acao: "logs", Alvo: auditTarget(args, "pods", "", "")}
	if err := checkUnknownArgs(args, "context", "namespace", "pod", "container", "tail_lines", "previous"); err != nil {
		return s.finish(ctx, rec, start, "negado", nil, err.Error(), deniedPayload(err.Error()))
	}
	// Reaproveita a validação de alvo fixando resource=pods.
	targetArgs := map[string]any{"resource": "pods"}
	for _, key := range []string{"context", "namespace"} {
		if v, ok := args[key]; ok {
			targetArgs[key] = v
		}
	}
	if v, ok := args["pod"]; ok {
		targetArgs["name"] = v
	}
	cfg, mode, namespace, _, pod, err := s.parseTarget(targetArgs, true)
	rec.Alvo = auditTarget(args, "pods", pod, mode)
	if err != nil {
		return s.finish(ctx, rec, start, "negado", nil, err.Error(), deniedPayload(err.Error()))
	}
	container, err := argString(args, "container", false)
	if err != nil || (container != "" && !mcpK8sContainerRe.MatchString(container)) {
		msg := "container inválido"
		if err != nil {
			msg = err.Error()
		}
		return s.finish(ctx, rec, start, "negado", nil, msg, deniedPayload(msg))
	}
	tail, hasTail, err := argInt(args, "tail_lines")
	if err != nil {
		return s.finish(ctx, rec, start, "negado", nil, err.Error(), deniedPayload(err.Error()))
	}
	if !hasTail {
		tail = mcpK8sDefaultLogLines
	}
	if tail < 1 || tail > mcpK8sMaxLogLines {
		msg := fmt.Sprintf("tail_lines fora do intervalo 1..%d", mcpK8sMaxLogLines)
		return s.finish(ctx, rec, start, "negado", nil, msg, deniedPayload(msg))
	}
	previous, err := argBool(args, "previous")
	if err != nil {
		return s.finish(ctx, rec, start, "negado", nil, err.Error(), deniedPayload(err.Error()))
	}
	kubectlArgs := []string{"logs", pod, "-n", namespace, fmt.Sprintf("--tail=%d", tail)}
	if container != "" {
		kubectlArgs = append(kubectlArgs, "--container="+container)
	}
	if previous {
		kubectlArgs = append(kubectlArgs, "--previous")
	}
	out, exit, errPayload := s.runKubectl(ctx, cfg, cfg.Kubeconfig, kubectlArgs)
	if errPayload != nil {
		return s.finish(ctx, rec, start, "permitido", exit, "kubectl falhou", errPayload)
	}
	payload := map[string]any{
		"contexto": cfg.Name, "namespace": namespace, "pod": pod,
		"saida": truncateK8sText(sanitizeK8sText(out, false), s.MaxOutput),
	}
	if container != "" {
		payload["container"] = container
	}
	return s.finish(ctx, rec, start, "permitido", exit, "", payload)
}

// HandleK8sDescribe descreve um recurso da allowlist, sanitizado/truncado
// (describe mostra env; a sanitização cobre os valores sensíveis).
func (s *MCPK8sService) HandleK8sDescribe(ctx context.Context, args map[string]any) (any, error) {
	start := s.now()
	rec := MCPK8sAuditRecord{Ferramenta: "k8s_describe", Acao: "describe"}
	if err := checkUnknownArgs(args, "context", "namespace", "resource", "name"); err != nil {
		return s.finish(ctx, rec, start, "negado", nil, err.Error(), deniedPayload(err.Error()))
	}
	cfg, mode, namespace, resource, name, err := s.parseTarget(args, true)
	rec.Alvo = auditTarget(args, resource, name, mode)
	if err != nil {
		return s.finish(ctx, rec, start, "negado", nil, err.Error(), deniedPayload(err.Error()))
	}
	out, exit, errPayload := s.runKubectl(ctx, cfg, cfg.Kubeconfig,
		[]string{"describe", resource, name, "-n", namespace})
	if errPayload != nil {
		return s.finish(ctx, rec, start, "permitido", exit, "kubectl falhou", errPayload)
	}
	payload := map[string]any{
		"contexto": cfg.Name, "namespace": namespace, "recurso": resource, "nome": name,
		"saida": truncateK8sText(sanitizeK8sText(out, false), s.MaxOutput),
	}
	return s.finish(ctx, rec, start, "permitido", exit, "", payload)
}

// Ações de escrita nomeadas. Nada de delete/apply/exec/port-forward.
var mcpK8sApprovedActions = map[string]bool{
	"rollout-restart": true,
	"scale":           true,
}

// mcpK8sApproval é o arquivo de aprovação fora do canal, escrito pelo
// humano (nunca pelo agente), 0600, uso único, validade curta:
//
//	{"tool":"k8s_approved_action","context":"lab","namespace":"laboratorio",
//	 "action":"scale","name":"web","replicas":3,
//	 "expires":1766000000,"approved_by":"thalis"}
type mcpK8sApproval struct {
	Tool      string `json:"tool,omitempty"`
	Context   string `json:"context"`
	Namespace string `json:"namespace"`
	Action    string `json:"action"`
	Name      string `json:"name"`
	Replicas  *int   `json:"replicas,omitempty"`
	// Template amarra a aprovação a um template nomeado (run_template);
	// Confirmacao é exigida no nível 4: "template:namespace/nome" exato.
	Template    string `json:"template,omitempty"`
	Confirmacao string `json:"confirmacao,omitempty"`
	Expires     int64  `json:"expires"`
	ApprovedBy  string `json:"approved_by"`
}

// consumeApproval valida e consome a aprovação de uso único. Só consome em
// casamento exato (contexto/namespace/ação/nome/réplicas) dentro da
// validade; expirada é removida; divergente fica para o humano revisar.
func (s *MCPK8sService) consumeApproval(want mcpK8sApproval) (approvedBy string, err error) {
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
	matches := (approval.Tool == "" || approval.Tool == "k8s_approved_action") &&
		approval.Context == want.Context &&
		approval.Namespace == want.Namespace &&
		approval.Action == want.Action &&
		approval.Name == want.Name &&
		approval.ApprovedBy != ""
	if matches && want.Action == "scale" {
		matches = approval.Replicas != nil && want.Replicas != nil && *approval.Replicas == *want.Replicas
	}
	if !matches {
		return "", errors.New("aprovação não corresponde a esta ação")
	}
	// Reivindica atomicamente (rename) antes de executar: duas chamadas
	// simultâneas não gastam a mesma aprovação.
	claimed := fmt.Sprintf("%s.consumido-%d-%d", s.ApprovalPath, os.Getpid(), s.now().UnixNano())
	if err := os.Rename(s.ApprovalPath, claimed); err != nil {
		return "", errors.New("aprovação já consumida")
	}
	_ = os.Remove(claimed)
	approvedBy = sanitizeK8sText(strings.TrimSpace(approval.ApprovedBy), true)
	if len(approvedBy) > 64 {
		approvedBy = approvedBy[:64]
	}
	return approvedBy, nil
}

// HandleK8sApprovedAction executa rollout-restart/scale em deployment,
// somente com modo readwrite-approved (nunca produção), kubeconfig
// aprovado separado e aprovação humana de uso único fora do canal.
func (s *MCPK8sService) HandleK8sApprovedAction(ctx context.Context, args map[string]any) (any, error) {
	start := s.now()
	rec := MCPK8sAuditRecord{Ferramenta: "k8s_approved_action"}
	deny := func(msg string) (any, error) {
		return s.finish(ctx, rec, start, "negado", nil, msg, deniedPayload(msg))
	}
	if err := checkUnknownArgs(args, "context", "namespace", "action", "name", "replicas"); err != nil {
		return deny(err.Error())
	}
	action, err := argString(args, "action", true)
	if err != nil {
		return deny(err.Error())
	}
	rec.Acao = action
	targetArgs := map[string]any{"resource": "deployments"}
	for _, key := range []string{"context", "namespace", "name"} {
		if v, ok := args[key]; ok {
			targetArgs[key] = v
		}
	}
	cfg, mode, namespace, _, name, err := s.parseTarget(targetArgs, true)
	rec.Alvo = auditTarget(args, "deployments", name, mode)
	if err != nil {
		return deny(err.Error())
	}
	if !mcpK8sApprovedActions[action] {
		return deny("ação de escrita desconhecida (permitidas: rollout-restart, scale)")
	}
	replicas, hasReplicas, err := argInt(args, "replicas")
	if err != nil {
		return deny(err.Error())
	}
	if action == "scale" {
		if !hasReplicas || replicas < mcpK8sMinReplicas || replicas > mcpK8sMaxReplicas {
			return deny(fmt.Sprintf("replicas obrigatório entre %d e %d para scale", mcpK8sMinReplicas, mcpK8sMaxReplicas))
		}
	} else if hasReplicas {
		return deny("replicas só vale para scale")
	}
	if mode != MCPK8sModeReadwriteApproved {
		return deny("namespace somente leitura")
	}
	if strings.TrimSpace(cfg.KubeconfigApproved) == "" {
		return deny("contexto sem kubeconfig de ações aprovadas")
	}
	want := mcpK8sApproval{Context: cfg.Name, Namespace: namespace, Action: action, Name: name}
	if action == "scale" {
		want.Replicas = intPtr(replicas)
	}
	approvedBy, err := s.consumeApproval(want)
	if err != nil {
		return deny(err.Error())
	}
	var kubectlArgs []string
	if action == "rollout-restart" {
		kubectlArgs = []string{"rollout", "restart", "deployment/" + name, "-n", namespace}
	} else {
		kubectlArgs = []string{"scale", "deployment/" + name, fmt.Sprintf("--replicas=%d", replicas), "-n", namespace}
	}
	out, exit, errPayload := s.runKubectl(ctx, cfg, cfg.KubeconfigApproved, kubectlArgs)
	decisao := "aprovado por " + approvedBy
	if errPayload != nil {
		return s.finish(ctx, rec, start, decisao, exit, "kubectl falhou após aprovação consumida", errPayload)
	}
	payload := map[string]any{
		"contexto": cfg.Name, "namespace": namespace, "acao": action, "nome": name,
		"aprovado_por": approvedBy,
		"saida":        truncateK8sText(sanitizeK8sText(strings.TrimSpace(out), false), s.MaxOutput),
	}
	if action == "scale" {
		payload["replicas"] = replicas
	}
	return s.finish(ctx, rec, start, decisao, exit, "", payload)
}

// --- definições para o servidor MCP plugar ---

// MCPK8sHandler é a assinatura dos handlers k8s_*: argumentos já
// decodificados do JSON-RPC, retorno serializável em JSON.
type MCPK8sHandler func(ctx context.Context, args map[string]any) (any, error)

// MCPK8sToolDefinition é uma ferramenta pronta para registrar no servidor.
type MCPK8sToolDefinition struct {
	Name        string
	Description string
	InputSchema map[string]any
	Handler     MCPK8sHandler
}

// MCPToolRegistrar é o contrato mínimo de registro; se o servidor tiver um
// tipo próprio, basta iterar MCPK8sTools e adaptar (ver topo do arquivo).
type MCPToolRegistrar interface {
	RegisterMCPTool(name, description string, inputSchema map[string]any, handler MCPK8sHandler)
}

// RegisterMCPK8sTools registra as cinco ferramentas k8s_* no servidor.
func RegisterMCPK8sTools(registrar MCPToolRegistrar, svc *MCPK8sService) {
	for _, tool := range MCPK8sTools(svc) {
		registrar.RegisterMCPTool(tool.Name, tool.Description, tool.InputSchema, tool.Handler)
	}
}

func mcpK8sSchema(properties map[string]any, required ...string) map[string]any {
	schema := map[string]any{
		"type":                 "object",
		"properties":           properties,
		"additionalProperties": false,
	}
	if len(required) > 0 {
		schema["required"] = required
	}
	return schema
}

func mcpK8sStringProp(description string, enum ...string) map[string]any {
	prop := map[string]any{"type": "string", "description": description}
	if len(enum) > 0 {
		prop["enum"] = enum
	}
	return prop
}

// MCPK8sTools devolve as definições das ferramentas Kubernetes.
func MCPK8sTools(svc *MCPK8sService) []MCPK8sToolDefinition {
	contextProp := mcpK8sStringProp("Nome público do contexto (ver k8s_list_contexts)")
	namespaceProp := mcpK8sStringProp("Namespace permitido pela política")
	resourceProp := mcpK8sStringProp("Recurso da allowlist", "pods", "services", "events", "deployments")
	return []MCPK8sToolDefinition{
		{
			Name:        "k8s_list_contexts",
			Description: "Contextos Kubernetes visíveis pela política (só nomes: contexto, namespaces e modo; sem servidor/token)",
			InputSchema: mcpK8sSchema(map[string]any{}),
			Handler:     svc.HandleK8sListContexts,
		},
		{
			Name:        "k8s_get",
			Description: "Lê pods/services/events/deployments de um namespace permitido (JSON sanitizado e truncado; sem secrets)",
			InputSchema: mcpK8sSchema(map[string]any{
				"context": contextProp, "namespace": namespaceProp, "resource": resourceProp,
				"name": mcpK8sStringProp("Nome do recurso (opcional; sem nome lista todos)"),
			}, "context", "namespace", "resource"),
			Handler: svc.HandleK8sGet,
		},
		{
			Name:        "k8s_logs",
			Description: "Fim do log de um pod permitido, sanitizado e truncado (máx. 1000 linhas)",
			InputSchema: mcpK8sSchema(map[string]any{
				"context": contextProp, "namespace": namespaceProp,
				"pod":        mcpK8sStringProp("Nome do pod"),
				"container":  mcpK8sStringProp("Container (opcional)"),
				"tail_lines": map[string]any{"type": "integer", "minimum": 1, "maximum": mcpK8sMaxLogLines, "description": "Linhas finais (padrão 200)"},
				"previous":   map[string]any{"type": "boolean", "description": "Log da instância anterior do container"},
			}, "context", "namespace", "pod"),
			Handler: svc.HandleK8sLogs,
		},
		{
			Name:        "k8s_describe",
			Description: "Describe de um recurso da allowlist em namespace permitido, sanitizado e truncado",
			InputSchema: mcpK8sSchema(map[string]any{
				"context": contextProp, "namespace": namespaceProp, "resource": resourceProp,
				"name": mcpK8sStringProp("Nome do recurso"),
			}, "context", "namespace", "resource", "name"),
			Handler: svc.HandleK8sDescribe,
		},
		{
			Name:        "k8s_approved_action",
			Description: "Escrita nomeada em deployment (rollout-restart ou scale) só com aprovação humana fora do canal, de uso único; nunca em produção",
			InputSchema: mcpK8sSchema(map[string]any{
				"context": contextProp, "namespace": namespaceProp,
				"action":   mcpK8sStringProp("Ação aprovada", "rollout-restart", "scale"),
				"name":     mcpK8sStringProp("Nome do deployment"),
				"replicas": map[string]any{"type": "integer", "minimum": mcpK8sMinReplicas, "maximum": mcpK8sMaxReplicas, "description": "Réplicas (obrigatório para scale)"},
			}, "context", "namespace", "action", "name"),
			Handler: svc.HandleK8sApprovedAction,
		},
	}
}
