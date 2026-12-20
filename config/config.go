package config

import (
	"fmt"
	"os"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// User representa um usuário com suas chaves SSH
type User struct {
	Name    string   `yaml:"name"`
	SSHKeys []string `yaml:"ssh_keys"`
}

// JumpHost representa um jump host configurado
type JumpHost struct {
	Name           string          `yaml:"name"`
	Host           string          `yaml:"host"`
	User           string          `yaml:"user"`
	Port           int             `yaml:"port"`
	LocalPortSOCKS int             `yaml:"local_port_socks,omitempty"` // Porta local do proxy SOCKS5 usada pelo 'sc tunnel' (padrão: 4000)
	Routes         *JumpHostRoutes `yaml:"routes,omitempty"`           // Rotas criadas antes do 'sc tunnel' para alcançar o jump host
}

// JumpHostRoutes define rotas estáticas necessárias para alcançar o jump host
// (ex: quando a VPN está em outro equipamento da rede local)
type JumpHostRoutes struct {
	Gateway  string   `yaml:"gateway,omitempty"`  // Gateway das rotas (ex: 192.168.1.36)
	Networks []string `yaml:"networks,omitempty"` // Redes em notação CIDR (ex: 10.0.0.0/8)
}

// HasRoutes indica se o jump host possui gateway e redes configurados
func (j *JumpHost) HasRoutes() bool {
	return j.Routes != nil && j.Routes.Gateway != "" && len(j.Routes.Networks) > 0
}

// Config representa a seção de configuração global
type Config struct {
	DefaultUser        string     `yaml:"default_user"`
	AutoCreate         bool       `yaml:"auto_create"`          // Se true, salva hosts não cadastrados automaticamente
	DirCpDefault       string     `yaml:"dir_cp_default"`       // Diretório padrão para downloads (ex: ~/sshControl)
	DisableUpdateCheck bool       `yaml:"disable_update_check"` // Se true, desliga a checagem de atualização em background (não afeta 'sc update')
	User               []User     `yaml:"users"`
	JumpHosts          []JumpHost `yaml:"jump_hosts"`
	Proxy              string     `yaml:"proxy"`      // IP:PORT do proxy (ex: 10.0.230.100:8080)
	ProxyPort          int        `yaml:"proxy_port"` // Porta local no host remoto (ex: 9999)
}

// Modos de acesso do servidor MCP ('sc mcp') por grupo/tag de hosts.
// Host sem grupo com política nasce negado e invisível para o agente.
const (
	// MCPModeDenied nega qualquer acesso MCP ao host (e o esconde de list_hosts).
	MCPModeDenied = "denied"
	// MCPModeReadonly permite apenas as ações de leitura da allowlist.
	MCPModeReadonly = "readonly"
	// MCPModeReadwriteApproved permite leitura e escrita nomeada com
	// aprovação humana fora do canal MCP, de uso único e validade curta.
	MCPModeReadwriteApproved = "readwrite-approved"
)

// Categorias de template do 'sc mcp'. Template é finalidade nomeada com
// comandos/ações fixos; o agente escolhe o template, nunca o comando.
const (
	MCPCategoriaAnalise     = "analise"
	MCPCategoriaDiagnostico = "diagnostico"
	MCPCategoriaImplantacao = "implantacao"
	MCPCategoriaAtualizacao = "atualizacao"
	MCPCategoriaManutencao  = "manutencao"
)

// Níveis de acesso dos templates: 1 leitura, 2 leitura sensível (logs),
// 3 escrita com aprovação fora do canal, 4 escrita crítica com aprovação
// reforçada (confirmação exata no arquivo de aprovação).
const (
	MCPNivelLeitura         = 1
	MCPNivelLeituraSensivel = 2
	MCPNivelEscritaAprovada = 3
	MCPNivelEscritaCritica  = 4
)

// MCPGroupPolicy é a política de um grupo (tag) de hosts no 'sc mcp'.
type MCPGroupPolicy struct {
	Mode string `yaml:"mode"` // denied | readonly | readwrite-approved
	// MaxLevel é o teto de nível de template do grupo (1-4). Zero usa o
	// padrão do modo: readonly até 2, readwrite-approved até 3. Nível 4
	// só com max_level: 4 explícito em grupo readwrite-approved nomeado.
	MaxLevel int `yaml:"max_level,omitempty"`
	// Templates, quando presente, é a lista fechada de templates do grupo.
	Templates []string `yaml:"templates,omitempty"`
	// Categories, quando presente, limita as categorias permitidas.
	Categories []string `yaml:"categories,omitempty"`
}

// MCPPolicy é a política efetiva de um host, já combinando as tags dele
// pelo lado mais restritivo.
type MCPPolicy struct {
	Mode       string
	MaxLevel   int
	Templates  []string // vazio = sem lista fechada (vale nível/categoria)
	Categories []string // vazio = todas as categorias até o nível máximo
}

// MCPConfig é o bloco 'mcp:' do config.yaml: política e limites do
// servidor MCP restrito. Sem este bloco (ou sem grupo para a tag do host),
// nenhum host é acessível pelo MCP.
type MCPConfig struct {
	// Groups mapeia tag do host -> política. Se o host tiver várias tags
	// com política, vale o modo mais restritivo.
	Groups map[string]MCPGroupPolicy `yaml:"groups,omitempty"`
	// User fixa o usuário SSH do caminho MCP (padrão: default_user).
	User string `yaml:"user,omitempty"`
	// JumpHost, opcional, é o nome do jump host usado por todas as
	// conexões MCP (o agente não escolhe jump host).
	JumpHost string `yaml:"jump_host,omitempty"`
	// AuditLog é o JSONL de auditoria encadeado por hash
	// (padrão: mcp-audit.log ao lado do config.yaml).
	AuditLog string `yaml:"audit_log,omitempty"`
	// ApprovalFile é o arquivo de aprovação fora do canal, 0600, uso único
	// (padrão: mcp-approval.json ao lado do config.yaml).
	ApprovalFile string `yaml:"approval_file,omitempty"`
	// KnownHosts é o arquivo de chaves conhecidas, sempre em modo estrito
	// no MCP (padrão: ~/.ssh/known_hosts).
	KnownHosts string `yaml:"known_hosts,omitempty"`
	// TimeoutSeconds é o teto de cada comando remoto (padrão: 30).
	TimeoutSeconds int `yaml:"timeout_s,omitempty"`
	// MaxOutputBytes é o teto da saída devolvida ao agente (padrão: 32768).
	MaxOutputBytes int `yaml:"max_output_bytes,omitempty"`
	// ApprovalTTLSeconds é a validade máxima aceita de uma aprovação
	// (padrão: 600, teto: 3600).
	ApprovalTTLSeconds int `yaml:"approval_ttl_s,omitempty"`
	// Cicd são os ambientes GitLab/Harbor/Argo CD acessíveis pelos
	// templates CI/CD, pelo nome público. Sem ambiente declarado, nenhum
	// template CI/CD executa. Endpoint e credencial ficam só aqui/no
	// ambiente do processo; o agente vê nome do ambiente e escopo.
	Cicd []MCPCicdAmbiente `yaml:"cicd,omitempty"`
}

// MCPCicdServico liga um serviço (gitlab/harbor/argocd) ao endpoint do
// ambiente e à credencial que só o processo alcança: variável de ambiente
// (token_env) ou arquivo 0600 (token_file), nunca valor no config nem no
// contexto do agente. Escopos é a lista fechada de projetos/apps que o
// agente pode consultar; vazia = nada acessível (fail closed).
type MCPCicdServico struct {
	Endpoint  string   `yaml:"endpoint"`
	TokenEnv  string   `yaml:"token_env,omitempty"`
	TokenFile string   `yaml:"token_file,omitempty"`
	Escopos   []string `yaml:"escopos,omitempty"`
}

// MCPCicdAmbiente é um ambiente CI/CD (laboratorio, producao...) com a
// mesma política dos grupos: modo, nível máximo, templates e categorias.
// Ambiente de produção (nome prod/producao/production) é sempre readonly,
// mesmo se o arquivo disser o contrário.
type MCPCicdAmbiente struct {
	Name       string         `yaml:"name"`
	Mode       string         `yaml:"mode"` // denied | readonly | readwrite-approved
	MaxLevel   int            `yaml:"max_level,omitempty"`
	Templates  []string       `yaml:"templates,omitempty"`
	Categories []string       `yaml:"categories,omitempty"`
	GitLab     MCPCicdServico `yaml:"gitlab,omitempty"`
	Harbor     MCPCicdServico `yaml:"harbor,omitempty"`
	ArgoCD     MCPCicdServico `yaml:"argocd,omitempty"`
}

// MCPCicdAmbientePorNome resolve o ambiente pelo nome público.
func (c *ConfigFile) MCPCicdAmbientePorNome(nome string) (MCPCicdAmbiente, bool) {
	for _, ambiente := range c.MCP.Cicd {
		if strings.EqualFold(ambiente.Name, nome) {
			return ambiente, true
		}
	}
	return MCPCicdAmbiente{}, false
}

// Host representa um host SSH
type Host struct {
	Name string   `yaml:"name"`
	Host string   `yaml:"host"`
	Port int      `yaml:"port"`
	Tags []string `yaml:"tags"`
}

// ConfigFile representa a estrutura completa do arquivo YAML
type ConfigFile struct {
	Config Config    `yaml:"config"`
	MCP    MCPConfig `yaml:"mcp,omitempty"`
	Hosts  []Host    `yaml:"hosts"`
}

// MCPModeForHost resolve o modo MCP de um host a partir das tags dele.
// Sem tag com política (ou com modo desconhecido) o host é negado.
// Com várias tags com política, vale o modo mais restritivo:
// denied < readonly < readwrite-approved.
func (c *ConfigFile) MCPModeForHost(host Host) string {
	mode := ""
	for _, tag := range host.Tags {
		policy, ok := c.MCP.Groups[tag]
		if !ok {
			// A comparação de tags do restante do sc ignora maiúsculas.
			for group, candidate := range c.MCP.Groups {
				if strings.EqualFold(group, tag) {
					policy, ok = candidate, true
					break
				}
			}
		}
		if !ok {
			continue
		}
		switch policy.Mode {
		case MCPModeDenied:
			return MCPModeDenied
		case MCPModeReadonly:
			mode = MCPModeReadonly
		case MCPModeReadwriteApproved:
			if mode == "" {
				mode = MCPModeReadwriteApproved
			}
		default:
			// Modo desconhecido (typo no config) não vira permissão.
			return MCPModeDenied
		}
	}
	if mode == "" {
		return MCPModeDenied
	}
	return mode
}

// MCPPolicyForHost combina as políticas das tags do host pelo lado mais
// restritivo: modo mais fechado, menor nível máximo, interseção das listas
// de templates/categorias declaradas. Sem política, denied nível 0.
func (c *ConfigFile) MCPPolicyForHost(host Host) MCPPolicy {
	mode := c.MCPModeForHost(host)
	if mode == MCPModeDenied {
		return MCPPolicy{Mode: MCPModeDenied}
	}
	maxLevel := MCPNivelEscritaCritica
	var templates, categories []string
	templatesDeclarados, categoriesDeclaradas := false, false
	for _, tag := range host.Tags {
		policy, ok := c.mcpGroupPolicy(tag)
		if !ok {
			continue
		}
		// Teto efetivo do grupo: explícito, ou padrão do modo dele.
		// Nível 4 só com max_level: 4 em grupo de escrita.
		teto := policy.MaxLevel
		if teto == 0 {
			if policy.Mode == MCPModeReadwriteApproved {
				teto = MCPNivelEscritaAprovada
			} else {
				teto = MCPNivelLeituraSensivel
			}
		}
		if policy.Mode != MCPModeReadwriteApproved && teto > MCPNivelLeituraSensivel {
			teto = MCPNivelLeituraSensivel
		}
		if teto < maxLevel {
			maxLevel = teto
		}
		if len(policy.Templates) > 0 {
			if !templatesDeclarados {
				templates, templatesDeclarados = policy.Templates, true
			} else {
				templates = intersectStrings(templates, policy.Templates)
			}
		}
		if len(policy.Categories) > 0 {
			if !categoriesDeclaradas {
				categories, categoriesDeclaradas = policy.Categories, true
			} else {
				categories = intersectStrings(categories, policy.Categories)
			}
		}
	}
	if mode == MCPModeReadonly && maxLevel > MCPNivelLeituraSensivel {
		maxLevel = MCPNivelLeituraSensivel
	}
	return MCPPolicy{Mode: mode, MaxLevel: maxLevel, Templates: templates, Categories: categories}
}

func (c *ConfigFile) mcpGroupPolicy(tag string) (MCPGroupPolicy, bool) {
	if policy, ok := c.MCP.Groups[tag]; ok {
		return policy, true
	}
	for group, policy := range c.MCP.Groups {
		if strings.EqualFold(group, tag) {
			return policy, true
		}
	}
	return MCPGroupPolicy{}, false
}

func intersectStrings(a, b []string) []string {
	set := map[string]bool{}
	for _, v := range b {
		set[v] = true
	}
	out := []string{}
	for _, v := range a {
		if set[v] {
			out = append(out, v)
		}
	}
	return out
}

// ValidateMCPGroups confere os modos declarados no bloco mcp, para um
// typo no config aparecer na subida do servidor em vez de negar em silêncio.
func (c *ConfigFile) ValidateMCPGroups() error {
	for group, policy := range c.MCP.Groups {
		switch policy.Mode {
		case MCPModeDenied, MCPModeReadonly, MCPModeReadwriteApproved:
		default:
			return fmt.Errorf("grupo mcp %q com modo desconhecido %q (use %q, %q ou %q)",
				group, policy.Mode, MCPModeDenied, MCPModeReadonly, MCPModeReadwriteApproved)
		}
		if policy.MaxLevel < 0 || policy.MaxLevel > MCPNivelEscritaCritica {
			return fmt.Errorf("grupo mcp %q com max_level inválido %d (use 1 a 4)", group, policy.MaxLevel)
		}
		for _, categoria := range policy.Categories {
			switch categoria {
			case MCPCategoriaAnalise, MCPCategoriaDiagnostico, MCPCategoriaImplantacao,
				MCPCategoriaAtualizacao, MCPCategoriaManutencao:
			default:
				return fmt.Errorf("grupo mcp %q com categoria desconhecida %q", group, categoria)
			}
		}
	}
	for _, ambiente := range c.MCP.Cicd {
		if strings.TrimSpace(ambiente.Name) == "" {
			return fmt.Errorf("ambiente cicd sem name no bloco mcp")
		}
		switch ambiente.Mode {
		case MCPModeDenied, MCPModeReadonly, MCPModeReadwriteApproved:
		default:
			return fmt.Errorf("ambiente cicd %q com modo desconhecido %q (use %q, %q ou %q)",
				ambiente.Name, ambiente.Mode, MCPModeDenied, MCPModeReadonly, MCPModeReadwriteApproved)
		}
		if ambiente.MaxLevel < 0 || ambiente.MaxLevel > MCPNivelEscritaCritica {
			return fmt.Errorf("ambiente cicd %q com max_level inválido %d (use 1 a 4)", ambiente.Name, ambiente.MaxLevel)
		}
		for _, categoria := range ambiente.Categories {
			switch categoria {
			case MCPCategoriaAnalise, MCPCategoriaDiagnostico, MCPCategoriaImplantacao,
				MCPCategoriaAtualizacao, MCPCategoriaManutencao:
			default:
				return fmt.Errorf("ambiente cicd %q com categoria desconhecida %q", ambiente.Name, categoria)
			}
		}
		for servico, cfg := range map[string]MCPCicdServico{
			"gitlab": ambiente.GitLab, "harbor": ambiente.Harbor, "argocd": ambiente.ArgoCD,
		} {
			if cfg.Endpoint != "" && !strings.HasPrefix(cfg.Endpoint, "https://") &&
				!strings.HasPrefix(cfg.Endpoint, "http://127.0.0.1") &&
				!strings.HasPrefix(cfg.Endpoint, "http://localhost") {
				return fmt.Errorf("ambiente cicd %q serviço %s com endpoint sem https", ambiente.Name, servico)
			}
		}
	}
	return nil
}

// LoadConfig carrega o arquivo de configuração YAML
func LoadConfig(filename string) (*ConfigFile, error) {
	data, err := os.ReadFile(filename)
	if err != nil {
		return nil, fmt.Errorf("erro ao ler arquivo: %w", err)
	}

	var cfg ConfigFile
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("erro ao parsear YAML: %w", err)
	}

	// Aplica valores default para campos não definidos
	cfg.applyDefaults()

	// NOTA: A validação de chaves SSH agora é feita apenas para o usuário efetivo
	// através da função ValidateEffectiveUserSSHKeys, chamada após determinar o usuário

	return &cfg, nil
}

// ValidateEffectiveUserSSHKeys valida as chaves SSH apenas do usuário efetivo
// Deve ser chamada após determinar qual usuário será usado na conexão
func ValidateEffectiveUserSSHKeys(user *User) {
	if user == nil {
		return
	}
	warnings := ValidateSSHKeyPairs(user)
	for _, warning := range warnings {
		fmt.Fprintf(os.Stderr, "⚠️  Aviso: %s\n", warning)
	}
}

// applyDefaults aplica valores padrão para campos não definidos na configuração
func (c *ConfigFile) applyDefaults() {
	// Define valor padrão para dir_cp_default se não estiver configurado
	if c.Config.DirCpDefault == "" {
		c.Config.DirCpDefault = "~/sshControl"
	}
}

// FindUser procura um usuário pelo nome
func (c *ConfigFile) FindUser(name string) *User {
	for i := range c.Config.User {
		if c.Config.User[i].Name == name {
			return &c.Config.User[i]
		}
	}
	return nil
}

// GetUserByIndex retorna um usuário pelo índice (1-based)
func (c *ConfigFile) GetUserByIndex(index int) *User {
	if index < 1 || index > len(c.Config.User) {
		return nil
	}
	return &c.Config.User[index-1]
}

// ResolveUser resolve um usuário por nome ou índice
// Aceita: "ubuntu" ou "1", "2", etc.
// Só trata como índice se a string for inteiramente numérica; caso contrário, busca por nome
func (c *ConfigFile) ResolveUser(identifier string) *User {
	if identifier == "" {
		return nil
	}

	// Só é índice se a string inteira for um número
	if index, err := strconv.Atoi(identifier); err == nil {
		return c.GetUserByIndex(index)
	}

	// Não é número, busca por nome
	return c.FindUser(identifier)
}

// GetProxyConfig retorna a configuração de proxy validada
func (c *Config) GetProxyConfig() (address string, port int, configured bool) {
	if c.Proxy == "" {
		return "", 0, false
	}

	port = c.ProxyPort
	if port == 0 {
		port = 9999 // porta padrão
	}

	return c.Proxy, port, true
}

// GetDownloadDir retorna o diretório padrão para downloads
// Se não configurado, retorna ~/sshControl como padrão
func (c *Config) GetDownloadDir() string {
	if c.DirCpDefault != "" {
		return ExpandHomePath(c.DirCpDefault)
	}
	// Padrão: ~/sshControl
	home, _ := os.UserHomeDir()
	return home + "/sshControl"
}

// GetDefaultUser retorna o primeiro usuário da configuração
func (c *ConfigFile) GetDefaultUser() *User {
	// Primeiro tenta usar o default_user configurado
	if c.Config.DefaultUser != "" {
		if user := c.FindUser(c.Config.DefaultUser); user != nil {
			return user
		}
	}

	// Fallback: retorna o primeiro usuário da lista
	if len(c.Config.User) > 0 {
		return &c.Config.User[0]
	}

	return nil
}

// GetEffectiveUser determina qual usuário usar baseado na precedência
// Prioridade: 1. selectedUser (via flag -u), 2. default_user, 3. primeiro da lista
func (c *ConfigFile) GetEffectiveUser(selectedUser *User) *User {
	if selectedUser != nil {
		return selectedUser
	}
	return c.GetDefaultUser()
}

// GetSSHKey retorna a primeira chave SSH disponível para o usuário
// Deprecated: Use GetSSHKeys para obter todas as chaves
func (c *ConfigFile) GetSSHKey(username string) string {
	for _, user := range c.Config.User {
		if user.Name == username && len(user.SSHKeys) > 0 {
			return ExpandHomePath(user.SSHKeys[0])
		}
	}
	return ""
}

// GetSSHKeys retorna todas as chaves SSH disponíveis para o usuário
func (c *ConfigFile) GetSSHKeys(username string) []string {
	for _, user := range c.Config.User {
		if user.Name == username && len(user.SSHKeys) > 0 {
			keys := make([]string, len(user.SSHKeys))
			for i, key := range user.SSHKeys {
				keys[i] = ExpandHomePath(key)
			}
			return keys
		}
	}
	return nil
}

// FindHost procura um host pelo nome
func (c *ConfigFile) FindHost(name string) *Host {
	for i := range c.Hosts {
		if c.Hosts[i].Name == name {
			return &c.Hosts[i]
		}
	}
	return nil
}

// FindHostByAddress procura um host pelo endereço (campo host)
func (c *ConfigFile) FindHostByAddress(address string) *Host {
	for i := range c.Hosts {
		if c.Hosts[i].Host == address {
			return &c.Hosts[i]
		}
	}
	return nil
}

// HasTag verifica se um host possui uma tag específica
func (h *Host) HasTag(tag string) bool {
	tagLower := strings.ToLower(tag)
	for _, t := range h.Tags {
		if strings.ToLower(t) == tagLower {
			return true
		}
	}
	return false
}

// IsAutoCreated verifica se o host foi criado automaticamente
func (h *Host) IsAutoCreated() bool {
	return h.HasTag("autocreated")
}

// AddHost adiciona um novo host à configuração (em memória)
func (c *ConfigFile) AddHost(host Host) {
	c.Hosts = append(c.Hosts, host)
}

// SaveConfig salva a configuração atual no arquivo YAML
func (c *ConfigFile) SaveConfig(filename string) error {
	data, err := yaml.Marshal(c)
	if err != nil {
		return fmt.Errorf("erro ao serializar configuração: %w", err)
	}

	// Adiciona o marcador YAML no início
	content := "---\n" + string(data) + "...\n"

	if err := os.WriteFile(filename, []byte(content), 0644); err != nil {
		return fmt.Errorf("erro ao salvar arquivo: %w", err)
	}

	return nil
}

// FindHostsByTag retorna todos os hosts que possuem a tag especificada
func (c *ConfigFile) FindHostsByTag(tag string) []Host {
	return c.FindHostsByTags([]string{tag})
}

// FindHostsByTags retorna os hosts que possuem TODAS as tags especificadas (interseção)
func (c *ConfigFile) FindHostsByTags(tags []string) []Host {
	if len(tags) == 0 {
		return nil
	}

	var hosts []Host
	for i := range c.Hosts {
		if c.Hosts[i].HasAllTags(tags) {
			hosts = append(hosts, c.Hosts[i])
		}
	}
	return hosts
}

// HasAllTags verifica se o host possui todas as tags informadas
func (h *Host) HasAllTags(tags []string) bool {
	for _, tag := range tags {
		if !h.HasTag(tag) {
			return false
		}
	}
	return true
}

// GetAllTags retorna todas as tags únicas cadastradas nos hosts
func (c *ConfigFile) GetAllTags() []string {
	tagSet := make(map[string]bool)
	for _, host := range c.Hosts {
		for _, tag := range host.Tags {
			tagSet[tag] = true
		}
	}

	var tags []string
	for tag := range tagSet {
		tags = append(tags, tag)
	}
	return tags
}

// GetHostsForTUI retorna hosts filtrados para exibição na TUI
// Exclui hosts com a tag "autocreated"
func (c *ConfigFile) GetHostsForTUI() []Host {
	var hosts []Host
	for _, host := range c.Hosts {
		if !host.IsAutoCreated() {
			hosts = append(hosts, host)
		}
	}
	return hosts
}

// FindJumpHost procura um jump host pelo nome
func (c *ConfigFile) FindJumpHost(name string) *JumpHost {
	for i := range c.Config.JumpHosts {
		if c.Config.JumpHosts[i].Name == name {
			return &c.Config.JumpHosts[i]
		}
	}
	return nil
}

// GetJumpHostByIndex retorna um jump host pelo índice (1-based)
func (c *ConfigFile) GetJumpHostByIndex(index int) *JumpHost {
	if index < 1 || index > len(c.Config.JumpHosts) {
		return nil
	}
	return &c.Config.JumpHosts[index-1]
}

// ResolveJumpHost resolve um jump host por nome ou índice
// Aceita: "jumpname" ou "1", "2", etc.
// Só trata como índice se a string for inteiramente numérica; caso contrário, busca por nome
func (c *ConfigFile) ResolveJumpHost(identifier string) *JumpHost {
	if identifier == "" {
		return nil
	}

	// Só é índice se a string inteira for um número
	if index, err := strconv.Atoi(identifier); err == nil {
		return c.GetJumpHostByIndex(index)
	}

	// Não é número, busca por nome
	return c.FindJumpHost(identifier)
}

// GetJumpHostSSHKey retorna a chave SSH do usuário configurado no jump host
// Deprecated: Use GetJumpHostSSHKeys para obter todas as chaves
func (c *ConfigFile) GetJumpHostSSHKey(jumpHost *JumpHost) string {
	if jumpHost == nil {
		return ""
	}

	// Busca o usuário do jump host no config
	user := c.FindUser(jumpHost.User)
	if user == nil || len(user.SSHKeys) == 0 {
		return ""
	}

	return ExpandHomePath(user.SSHKeys[0])
}

// GetJumpHostSSHKeys retorna todas as chaves SSH do usuário configurado no jump host
func (c *ConfigFile) GetJumpHostSSHKeys(jumpHost *JumpHost) []string {
	if jumpHost == nil {
		return nil
	}

	// Busca o usuário do jump host no config
	user := c.FindUser(jumpHost.User)
	if user == nil || len(user.SSHKeys) == 0 {
		return nil
	}

	keys := make([]string, len(user.SSHKeys))
	for i, key := range user.SSHKeys {
		keys[i] = ExpandHomePath(key)
	}
	return keys
}

// FormatConnection formata a string de conexão SSH
func FormatConnection(user, host string, port int, sshKey string) string {
	conn := fmt.Sprintf("conexao - %s@%s:%d", user, host, port)
	if sshKey != "" {
		conn += fmt.Sprintf(" -i %s", sshKey)
	}
	return conn
}

func ExpandHomePath(path string) string {
	if strings.HasPrefix(path, "~/") {
		home, _ := os.UserHomeDir()
		return home + path[1:]
	}
	return path
}

// fileExists verifica se um arquivo existe
func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// ValidateSSHKeyPairs valida se existem arquivos .pub correspondentes às chaves privadas
// Retorna uma lista de avisos para chaves sem par público
func ValidateSSHKeyPairs(user *User) []string {
	var warnings []string

	for _, keyPath := range user.SSHKeys {
		expandedKeyPath := ExpandHomePath(keyPath)

		// Verifica se a chave privada existe
		if !fileExists(expandedKeyPath) {
			warnings = append(warnings, fmt.Sprintf("Chave privada não encontrada para usuário '%s': %s", user.Name, keyPath))
			continue
		}

		// Verifica se o arquivo .pub correspondente existe
		pubKeyPath := expandedKeyPath + ".pub"
		if !fileExists(pubKeyPath) {
			warnings = append(warnings, fmt.Sprintf("Chave pública não encontrada para usuário '%s': %s.pub (auto-instalação desabilitada)", user.Name, keyPath))
		}
	}

	return warnings
}
