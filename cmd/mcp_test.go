package cmd

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/alexeiev/sshControl/config"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// novoServidorMCPTeste monta um servidor com política de laboratório e
// executor falso que registra os comandos (sem SSH real).
func novoServidorMCPTeste(t *testing.T) (*MCPServer, *[]string) {
	t.Helper()
	dir := t.TempDir()
	cfg := &config.ConfigFile{
		Config: config.Config{
			DefaultUser: "ubuntu",
			User:        []config.User{{Name: "ubuntu", SSHKeys: []string{filepath.Join(dir, "id_teste")}}},
		},
		MCP: config.MCPConfig{Groups: map[string]config.MCPGroupPolicy{
			"laboratorio": {Mode: config.MCPModeReadwriteApproved},
			"producao":    {Mode: config.MCPModeReadonly},
			"bloqueado":   {Mode: config.MCPModeDenied},
		}},
		Hosts: []config.Host{
			{Name: "web1", Host: "10.0.0.11", Port: 22, Tags: []string{"laboratorio"}},
			{Name: "db1", Host: "10.0.0.12", Port: 2222, Tags: []string{"producao"}},
			{Name: "segredo1", Host: "10.0.0.13", Port: 22, Tags: []string{"sem-politica"}},
			{Name: "negado1", Host: "10.0.0.14", Port: 22, Tags: []string{"bloqueado"}},
		},
	}
	server, err := NewMCPServer(cfg, filepath.Join(dir, "config.yaml"), MCPServerOptions{Version: "teste"})
	if err != nil {
		t.Fatalf("NewMCPServer: %v", err)
	}
	comandos := &[]string{}
	server.executarRemoto = func(host config.Host, comando string) (int, string, error) {
		*comandos = append(*comandos, host.Name+": "+comando)
		// Saída com o IP real de propósito: a resposta tem que trocar pelo apelido.
		return 0, "ok em " + host.Host + "\n", nil
	}
	return server, comandos
}

func chamarFerramenta(t *testing.T, server *MCPServer, name string, args map[string]any) (map[string]any, bool) {
	t.Helper()
	payload, isError := server.callTool(name, args)
	return payload, isError
}

func TestMCPListHostsSemIPNemUsuario(t *testing.T) {
	t.Parallel()
	server, _ := novoServidorMCPTeste(t)

	payload, isError := chamarFerramenta(t, server, "list_hosts", map[string]any{})
	if isError {
		t.Fatalf("list_hosts falhou: %v", payload)
	}
	raw, _ := json.Marshal(payload)
	for _, vazamento := range []string{"10.0.0.", "ubuntu", "2222", "segredo1", "negado1"} {
		if strings.Contains(string(raw), vazamento) {
			t.Fatalf("list_hosts vazou %q: %s", vazamento, raw)
		}
	}
	hosts := payload["hosts"].([]map[string]any)
	if len(hosts) != 2 || hosts[0]["host"] != "db1" || hosts[1]["host"] != "web1" {
		t.Fatalf("hosts visíveis inesperados: %v", hosts)
	}
	if hosts[0]["modo"] != "readonly" || hosts[1]["modo"] != "readwrite-approved" {
		t.Fatalf("modos inesperados: %v", hosts)
	}

	payload, _ = chamarFerramenta(t, server, "list_hosts", map[string]any{"tag": "producao"})
	if hosts := payload["hosts"].([]map[string]any); len(hosts) != 1 || hosts[0]["host"] != "db1" {
		t.Fatalf("filtro por tag falhou: %v", payload)
	}
}

func TestMCPRunReadonlyAllowlist(t *testing.T) {
	t.Parallel()
	server, comandos := novoServidorMCPTeste(t)

	payload, isError := chamarFerramenta(t, server, "run_readonly",
		map[string]any{"host": "db1", "action": "uptime"})
	if isError || payload["exit_code"] != 0 {
		t.Fatalf("uptime em readonly deveria passar: %v", payload)
	}
	if strings.Contains(payload["saida"].(string), "10.0.0.12") {
		t.Fatalf("saída vazou IP: %v", payload["saida"])
	}

	casos := []struct {
		nome string
		args map[string]any
	}{
		{"ação fora da allowlist", map[string]any{"host": "web1", "action": "cat-etc-passwd"}},
		{"shell livre", map[string]any{"host": "web1", "action": "uptime; rm -rf /"}},
		{"injeção no serviço", map[string]any{"host": "web1", "action": "systemctl-status", "service": "nginx; reboot"}},
		{"serviço virando opção", map[string]any{"host": "web1", "action": "systemctl-status", "service": "--all"}},
		{"journal acima do teto", map[string]any{"host": "web1", "action": "journalctl-tail", "lines": float64(201)}},
		{"argumento desconhecido", map[string]any{"host": "web1", "action": "uptime", "comando": "id"}},
		{"host sem política", map[string]any{"host": "segredo1", "action": "uptime"}},
		{"host denied", map[string]any{"host": "negado1", "action": "uptime"}},
		{"host inexistente", map[string]any{"host": "nao-existe", "action": "uptime"}},
	}
	for _, tc := range casos {
		t.Run(tc.nome, func(t *testing.T) {
			antes := len(*comandos)
			payload, isError := chamarFerramenta(t, server, "run_readonly", tc.args)
			if !isError {
				t.Fatalf("deveria negar, payload: %v", payload)
			}
			if len(*comandos) != antes {
				t.Fatalf("executou mesmo negando: %v", *comandos)
			}
		})
	}

	// Host negado e inexistente são indistinguíveis para o agente.
	negado, _ := chamarFerramenta(t, server, "run_readonly", map[string]any{"host": "segredo1", "action": "uptime"})
	inexistente, _ := chamarFerramenta(t, server, "run_readonly", map[string]any{"host": "nao-existe", "action": "uptime"})
	if negado["erro"] != inexistente["erro"] {
		t.Fatalf("respostas diferentes vazam existência: %v vs %v", negado, inexistente)
	}

	// Comandos estruturados montados exatamente.
	_, _ = chamarFerramenta(t, server, "run_readonly",
		map[string]any{"host": "web1", "action": "systemctl-status", "service": "nginx"})
	_, _ = chamarFerramenta(t, server, "run_readonly",
		map[string]any{"host": "web1", "action": "journalctl-tail", "unit": "nginx", "lines": float64(20)})
	ultimos := (*comandos)[len(*comandos)-2:]
	if ultimos[0] != "web1: systemctl status nginx --no-pager" ||
		ultimos[1] != "web1: journalctl --no-pager -n 20 -u nginx" {
		t.Fatalf("comandos montados inesperados: %v", ultimos)
	}
}

func escreverAprovacao(t *testing.T, server *MCPServer, approval mcpApproval, perm os.FileMode) {
	t.Helper()
	data, err := json.Marshal(approval)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(server.approvalPath, data, perm); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(server.approvalPath, perm); err != nil {
		t.Fatal(err)
	}
}

func TestMCPRunApprovedExigeAprovacaoForaDoCanal(t *testing.T) {
	t.Parallel()
	server, comandos := novoServidorMCPTeste(t)
	args := map[string]any{"host": "web1", "action": "systemctl-restart", "service": "nginx"}

	// Sem aprovação: negado, nada executa.
	if payload, isError := chamarFerramenta(t, server, "run_approved", args); !isError {
		t.Fatalf("sem aprovação deveria negar: %v", payload)
	}
	if len(*comandos) != 0 {
		t.Fatalf("executou sem aprovação: %v", *comandos)
	}

	// Grupo readonly: negado mesmo com aprovação válida.
	escreverAprovacao(t, server, mcpApproval{
		Host: "db1", Action: "systemctl-restart", Service: "nginx",
		ApprovedBy: "thalis", Expires: time.Now().Add(5 * time.Minute).Unix(),
	}, 0o600)
	if payload, isError := chamarFerramenta(t, server, "run_approved",
		map[string]any{"host": "db1", "action": "systemctl-restart", "service": "nginx"}); !isError {
		t.Fatalf("readonly deveria negar escrita: %v", payload)
	}

	// Aprovação para outro serviço não vale e não é consumida.
	escreverAprovacao(t, server, mcpApproval{
		Host: "web1", Action: "systemctl-restart", Service: "postgresql",
		ApprovedBy: "thalis", Expires: time.Now().Add(5 * time.Minute).Unix(),
	}, 0o600)
	if _, isError := chamarFerramenta(t, server, "run_approved", args); !isError {
		t.Fatal("aprovação de outro serviço deveria negar")
	}
	if _, err := os.Stat(server.approvalPath); err != nil {
		t.Fatal("aprovação divergente não deveria ser consumida")
	}

	// Expirada e com validade longa demais: negadas.
	escreverAprovacao(t, server, mcpApproval{
		Host: "web1", Action: "systemctl-restart", Service: "nginx",
		ApprovedBy: "thalis", Expires: time.Now().Add(-time.Minute).Unix(),
	}, 0o600)
	if _, isError := chamarFerramenta(t, server, "run_approved", args); !isError {
		t.Fatal("aprovação expirada deveria negar")
	}
	escreverAprovacao(t, server, mcpApproval{
		Host: "web1", Action: "systemctl-restart", Service: "nginx",
		ApprovedBy: "thalis", Expires: time.Now().Add(24 * time.Hour).Unix(),
	}, 0o600)
	if _, isError := chamarFerramenta(t, server, "run_approved", args); !isError {
		t.Fatal("validade longa demais deveria negar")
	}

	// Permissão larga: negada.
	escreverAprovacao(t, server, mcpApproval{
		Host: "web1", Action: "systemctl-restart", Service: "nginx",
		ApprovedBy: "thalis", Expires: time.Now().Add(5 * time.Minute).Unix(),
	}, 0o644)
	if _, isError := chamarFerramenta(t, server, "run_approved", args); !isError {
		t.Fatal("aprovação 0644 deveria negar")
	}

	// Válida: executa uma vez, consome, e a repetição é negada.
	escreverAprovacao(t, server, mcpApproval{
		Host: "web1", Action: "systemctl-restart", Service: "nginx",
		ApprovedBy: "thalis", Expires: time.Now().Add(5 * time.Minute).Unix(),
	}, 0o600)
	payload, isError := chamarFerramenta(t, server, "run_approved", args)
	if isError || payload["aprovado_por"] != "thalis" {
		t.Fatalf("com aprovação válida deveria executar: %v", payload)
	}
	if _, err := os.Stat(server.approvalPath); !os.IsNotExist(err) {
		t.Fatal("aprovação deveria ter sido consumida")
	}
	if _, isError := chamarFerramenta(t, server, "run_approved", args); !isError {
		t.Fatal("repetir sem nova aprovação deveria negar")
	}
	if len(*comandos) != 1 || (*comandos)[0] != "web1: systemctl restart nginx" {
		t.Fatalf("comandos executados inesperados: %v", *comandos)
	}
}

func TestMCPAuditoriaEncadeadaComIPSoNoLog(t *testing.T) {
	t.Parallel()
	server, _ := novoServidorMCPTeste(t)
	server.task = "tarefa-teste"
	server.llm = "agent-teste"

	_, _ = chamarFerramenta(t, server, "list_hosts", map[string]any{})
	_, _ = chamarFerramenta(t, server, "run_readonly", map[string]any{"host": "web1", "action": "df"})
	_, _ = chamarFerramenta(t, server, "run_readonly", map[string]any{"host": "segredo1", "action": "df"})
	_, _ = chamarFerramenta(t, server, "ferramenta-que-nao-existe", map[string]any{})

	info, err := os.Stat(server.auditor.path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("auditoria deveria existir com 0600: %v %v", info, err)
	}
	count, err := VerifyMCPAuditLog(server.auditor.path)
	if err != nil || count != 4 {
		t.Fatalf("VerifyMCPAuditLog = %d, %v; esperado 4 registros válidos", count, err)
	}

	data, _ := os.ReadFile(server.auditor.path)
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	var segundo map[string]any
	if err := json.Unmarshal([]byte(lines[1]), &segundo); err != nil {
		t.Fatal(err)
	}
	alvo := segundo["alvo"].(map[string]any)
	if alvo["ip_alvo"] != "10.0.0.11" || alvo["host"] != "web1" {
		t.Fatalf("alvo da auditoria sem IP/host esperados: %v", alvo)
	}
	origem := segundo["origem"].(map[string]any)
	for _, campo := range []string{"processo", "pid", "usuario", "maquina", "ip_origem"} {
		if _, ok := origem[campo]; !ok {
			t.Fatalf("origem sem campo %s: %v", campo, origem)
		}
	}
	if segundo["task"] != "tarefa-teste" || segundo["llm"] != "agent-teste" ||
		segundo["ferramenta"] != "run_readonly" || segundo["decisao"] != "permitido" {
		t.Fatalf("registro incompleto: %v", segundo)
	}
	var terceiro map[string]any
	_ = json.Unmarshal([]byte(lines[2]), &terceiro)
	if terceiro["decisao"] != "negado" {
		t.Fatalf("tentativa fora da política deveria auditar negado: %v", terceiro)
	}

	// Alterar uma linha quebra a conferência.
	adulterado := strings.Replace(string(data), `"decisao":"negado"`, `"decisao":"permitido"`, 1)
	adulteradoPath := filepath.Join(t.TempDir(), "audit.log")
	if err := os.WriteFile(adulteradoPath, []byte(adulterado), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyMCPAuditLog(adulteradoPath); err == nil {
		t.Fatal("auditoria adulterada deveria falhar na conferência")
	}
}

func TestMCPProtocoloStdio(t *testing.T) {
	t.Parallel()
	server, _ := novoServidorMCPTeste(t)
	entrada := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","clientInfo":{"name":"agent-teste"}}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"list_hosts","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"metodo/inexistente"}`,
		`isto nao e json`,
	}, "\n") + "\n"

	var saida strings.Builder
	if err := server.Serve(strings.NewReader(entrada), &saida); err != nil {
		t.Fatalf("Serve: %v", err)
	}
	linhas := strings.Split(strings.TrimSpace(saida.String()), "\n")
	if len(linhas) != 5 {
		t.Fatalf("esperadas 5 respostas (notificação sem resposta), obtidas %d:\n%s", len(linhas), saida.String())
	}
	for _, linha := range linhas {
		var resposta map[string]any
		if err := json.Unmarshal([]byte(linha), &resposta); err != nil {
			t.Fatalf("stdout com linha fora do protocolo: %q", linha)
		}
	}
	if !strings.Contains(linhas[1], `"list_hosts"`) || !strings.Contains(linhas[1], `"run_approved"`) {
		t.Fatalf("tools/list incompleto: %s", linhas[1])
	}
	if strings.Contains(linhas[2], "10.0.0.") {
		t.Fatalf("tools/call vazou IP: %s", linhas[2])
	}
	if !strings.Contains(linhas[3], "-32601") || !strings.Contains(linhas[4], "-32700") {
		t.Fatalf("erros JSON-RPC inesperados: %s / %s", linhas[3], linhas[4])
	}
	if server.llm != "agent-teste" {
		t.Fatalf("llm deveria vir do clientInfo: %q", server.llm)
	}
}

func TestMCPHostKeyEstrita(t *testing.T) {
	t.Parallel()
	key, outra := testHostKey(t), testHostKey(t)
	remote := &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 2222}
	filename := filepath.Join(t.TempDir(), ".ssh", "known_hosts")

	// Desconhecida: recusada e nada salvo (sem TOFU).
	if err := newHostKeyCallback(filename, false, true)("web1:22", remote, key); err == nil {
		t.Fatal("modo estrito aceitou chave desconhecida")
	}
	if _, err := os.Stat(filename); !os.IsNotExist(err) {
		t.Fatal("modo estrito salvou chave desconhecida")
	}

	// Cadastrada: aceita. Divergente: recusada mesmo com ignoreMismatch.
	if err := saveHostKey(filename, "web1:22", key); err != nil {
		t.Fatal(err)
	}
	if err := newHostKeyCallback(filename, false, true)("web1:22", remote, key); err != nil {
		t.Fatalf("chave cadastrada recusada no modo estrito: %v", err)
	}
	if err := newHostKeyCallback(filename, true, true)("web1:22", remote, outra); err == nil {
		t.Fatal("modo estrito aceitou chave divergente com ignoreMismatch")
	}
}

// --- servidor SSH de teste com chave pública, exec e tcpip-forward ---

type servidorSSHTeste struct {
	endereco string
	hostKey  ssh.PublicKey
	mu       sync.Mutex
	comandos []string
	onExec   func(comando string) string
}

func startServidorSSHTeste(t *testing.T, authorized ssh.PublicKey) *servidorSSHTeste {
	t.Helper()
	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hostSigner, err := ssh.NewSignerFromKey(hostPriv)
	if err != nil {
		t.Fatal(err)
	}
	servidor := &servidorSSHTeste{hostKey: hostSigner.PublicKey()}
	cfg := &ssh.ServerConfig{
		PublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if string(key.Marshal()) == string(authorized.Marshal()) {
				return nil, nil
			}
			return nil, fmt.Errorf("chave não autorizada")
		},
		PasswordCallback: func(_ ssh.ConnMetadata, _ []byte) (*ssh.Permissions, error) {
			return nil, fmt.Errorf("senha não aceita neste servidor de teste")
		},
	}
	cfg.AddHostKey(hostSigner)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	servidor.endereco = ln.Addr().String()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go servidor.atender(conn, cfg)
		}
	}()
	return servidor
}

func (s *servidorSSHTeste) atender(nConn net.Conn, cfg *ssh.ServerConfig) {
	serverConn, chans, reqs, err := ssh.NewServerConn(nConn, cfg)
	if err != nil {
		nConn.Close()
		return
	}
	go s.atenderGlobalRequests(serverConn, reqs)
	for newChan := range chans {
		if newChan.ChannelType() != "session" {
			newChan.Reject(ssh.UnknownChannelType, "apenas session")
			continue
		}
		channel, requests, err := newChan.Accept()
		if err != nil {
			continue
		}
		go s.atenderSessao(channel, requests)
	}
}

func (s *servidorSSHTeste) atenderGlobalRequests(serverConn *ssh.ServerConn, reqs <-chan *ssh.Request) {
	for req := range reqs {
		if req.Type != "tcpip-forward" {
			req.Reply(false, nil)
			continue
		}
		var payload struct {
			Addr string
			Port uint32
		}
		if err := ssh.Unmarshal(req.Payload, &payload); err != nil {
			req.Reply(false, nil)
			continue
		}
		listener, err := net.Listen("tcp", net.JoinHostPort(payload.Addr, strconv.Itoa(int(payload.Port))))
		if err != nil {
			req.Reply(false, nil)
			continue
		}
		req.Reply(true, nil)
		go func() {
			defer listener.Close()
			for {
				conn, err := listener.Accept()
				if err != nil {
					return
				}
				go s.encaminharParaCliente(serverConn, conn, payload)
			}
		}()
	}
}

func (s *servidorSSHTeste) encaminharParaCliente(serverConn *ssh.ServerConn, conn net.Conn, bind struct {
	Addr string
	Port uint32
}) {
	defer conn.Close()
	originHost, originPortText, _ := net.SplitHostPort(conn.RemoteAddr().String())
	originPort, _ := strconv.Atoi(originPortText)
	payload := ssh.Marshal(struct {
		Addr       string
		Port       uint32
		OriginAddr string
		OriginPort uint32
	}{bind.Addr, bind.Port, originHost, uint32(originPort)})
	channel, requests, err := serverConn.OpenChannel("forwarded-tcpip", payload)
	if err != nil {
		return
	}
	defer channel.Close()
	go ssh.DiscardRequests(requests)
	go func() { io.Copy(channel, conn); channel.CloseWrite() }()
	io.Copy(conn, channel)
}

func (s *servidorSSHTeste) atenderSessao(channel ssh.Channel, requests <-chan *ssh.Request) {
	defer channel.Close()
	for req := range requests {
		var payload struct{ Command string }
		if req.Type != "exec" || ssh.Unmarshal(req.Payload, &payload) != nil {
			req.Reply(false, nil)
			continue
		}
		req.Reply(true, nil)
		s.mu.Lock()
		s.comandos = append(s.comandos, payload.Command)
		onExec := s.onExec
		s.mu.Unlock()
		saida := "saída remota\n"
		if onExec != nil {
			saida = onExec(payload.Command)
		}
		io.WriteString(channel, saida)
		channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
		return
	}
}

func gerarChaveCliente(t *testing.T, dir string) (string, ssh.PublicKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	privBytes, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "id_teste")
	if err := os.WriteFile(path, pem.EncodeToMemory(privBytes), 0o600); err != nil {
		t.Fatal(err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return path, sshPub
}

func TestMCPExecucaoRealComHostKeyEstrita(t *testing.T) {
	dir := t.TempDir()
	keyPath, clientPub := gerarChaveCliente(t, dir)
	servidor := startServidorSSHTeste(t, clientPub)
	host, portText, _ := net.SplitHostPort(servidor.endereco)
	port, _ := strconv.Atoi(portText)

	cfg := &config.ConfigFile{
		Config: config.Config{
			DefaultUser: "ubuntu",
			User:        []config.User{{Name: "ubuntu", SSHKeys: []string{keyPath}}},
		},
		MCP: config.MCPConfig{Groups: map[string]config.MCPGroupPolicy{
			"laboratorio": {Mode: config.MCPModeReadonly},
		}},
		Hosts: []config.Host{{Name: "web1", Host: host, Port: port, Tags: []string{"laboratorio"}}},
	}
	knownHosts := filepath.Join(dir, "known_hosts")
	server, err := NewMCPServer(cfg, filepath.Join(dir, "config.yaml"),
		MCPServerOptions{Version: "teste", KnownHosts: knownHosts})
	if err != nil {
		t.Fatal(err)
	}

	// Sem chave cadastrada: estrito recusa, sem salvar e sem vazar endereço.
	payload, isError := chamarFerramenta(t, server, "run_readonly",
		map[string]any{"host": "web1", "action": "uptime"})
	if !isError || !strings.Contains(payload["erro"].(string), "chave SSH") {
		t.Fatalf("host key desconhecida deveria recusar: %v", payload)
	}
	if strings.Contains(payload["erro"].(string), servidor.endereco) {
		t.Fatalf("erro vazou endereço: %v", payload)
	}
	if _, err := os.Stat(knownHosts); !os.IsNotExist(err) {
		t.Fatal("known_hosts não deveria ter sido criado pelo MCP")
	}

	// Com a chave cadastrada (uso pessoal), executa com a chave do config.
	if err := saveHostKey(knownHosts, servidor.endereco, servidor.hostKey); err != nil {
		t.Fatal(err)
	}
	payload, isError = chamarFerramenta(t, server, "run_readonly",
		map[string]any{"host": "web1", "action": "uptime"})
	if isError || payload["exit_code"] != 0 {
		t.Fatalf("execução real falhou: %v", payload)
	}
	servidor.mu.Lock()
	defer servidor.mu.Unlock()
	if len(servidor.comandos) != 1 || servidor.comandos[0] != "uptime" {
		t.Fatalf("comando remoto inesperado: %v", servidor.comandos)
	}
}

func TestProxyReversoFuncionaComComando(t *testing.T) {
	dir := t.TempDir()
	keyPath, clientPub := gerarChaveCliente(t, dir)
	servidor := startServidorSSHTeste(t, clientPub)
	host, portText, _ := net.SplitHostPort(servidor.endereco)
	port, _ := strconv.Atoi(portText)

	// "Proxy" local: ecoa o que receber.
	proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer proxyLn.Close()
	go func() {
		for {
			conn, err := proxyLn.Accept()
			if err != nil {
				return
			}
			go func() { io.Copy(conn, conn); conn.Close() }()
		}
	}()

	// Porta livre para o forwarding reverso no "host remoto".
	livre, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	proxyPort := livre.Addr().(*net.TCPAddr).Port
	livre.Close()

	// Durante o comando, o servidor usa o proxy reverso e devolve o eco.
	servidor.onExec = func(comando string) string {
		conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(proxyPort)), 3*time.Second)
		if err != nil {
			return "proxy-indisponivel: " + err.Error() + "\n"
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(3 * time.Second))
		io.WriteString(conn, "ping-proxy")
		buf := make([]byte, len("ping-proxy"))
		if _, err := io.ReadFull(conn, buf); err != nil {
			return "proxy-sem-eco: " + err.Error() + "\n"
		}
		return "eco:" + string(buf) + "\n"
	}

	conn := &SSHConnection{
		User: "ubuntu", Host: host, Port: port, SSHKeys: []string{keyPath},
		Command: "curl -x http://127.0.0.1:9999 exemplo", ProxyEnabled: true,
		ProxyAddress: proxyLn.Addr().String(), ProxyPort: proxyPort,
		InteractivePasswordAllowed: false,
		HostKeyOptions: HostKeyOptions{
			KnownHostsFile: trustedTestHostKeys(t, map[string]ssh.PublicKey{servidor.endereco: servidor.hostKey}),
		},
	}
	output, exitCode, err := conn.ExecuteCommandWithOutput()
	if err != nil || exitCode != 0 {
		t.Fatalf("ExecuteCommandWithOutput: exit=%d err=%v saída=%q", exitCode, err, output)
	}
	if !strings.Contains(output, "eco:ping-proxy") {
		t.Fatalf("proxy reverso não funcionou durante o -c: %q", output)
	}
}

func TestSSHAgentAuthDeVerdade(t *testing.T) {
	dir := t.TempDir()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyring := agent.NewKeyring()
	if err := keyring.Add(agent.AddedKey{PrivateKey: priv}); err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(dir, "agent.sock")
	ln, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go agent.ServeAgent(keyring, conn)
		}
	}()
	t.Setenv("SSH_AUTH_SOCK", socket)

	conn := &SSHConnection{}
	if auth := conn.getSSHAgentAuth(); auth == nil {
		t.Fatal("getSSHAgentAuth retornou nil com agent disponível")
	}
	// Sem chave em arquivo e sem senha, o agent é o método de autenticação.
	if methods := conn.createAuthMethods(nil, "teste"); len(methods) != 1 {
		t.Fatalf("esperado só o método agent, obtidos %d", len(methods))
	}
	agentConn, err := net.Dial("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	signers, err := agent.NewClient(agentConn).Signers()
	if err != nil || len(signers) != 1 {
		t.Fatalf("agent deveria oferecer 1 signer: %v %v", signers, err)
	}
}
