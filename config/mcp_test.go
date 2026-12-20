package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMCPModeForHost(t *testing.T) {
	t.Parallel()
	cfg := &ConfigFile{MCP: MCPConfig{Groups: map[string]MCPGroupPolicy{
		"laboratorio": {Mode: MCPModeReadwriteApproved},
		"producao":    {Mode: MCPModeReadonly},
		"bloqueado":   {Mode: MCPModeDenied},
		"typo":        {Mode: "read-write"},
	}}}

	tests := []struct {
		name string
		tags []string
		want string
	}{
		{name: "sem tag", tags: nil, want: MCPModeDenied},
		{name: "tag sem política", tags: []string{"web"}, want: MCPModeDenied},
		{name: "laboratório", tags: []string{"laboratorio"}, want: MCPModeReadwriteApproved},
		{name: "produção", tags: []string{"producao"}, want: MCPModeReadonly},
		{name: "denied explícito", tags: []string{"bloqueado", "laboratorio"}, want: MCPModeDenied},
		{name: "mais restritivo vence", tags: []string{"laboratorio", "producao"}, want: MCPModeReadonly},
		{name: "ordem não importa", tags: []string{"producao", "laboratorio"}, want: MCPModeReadonly},
		{name: "modo desconhecido nega", tags: []string{"typo"}, want: MCPModeDenied},
		{name: "tag ignora maiúsculas", tags: []string{"Producao"}, want: MCPModeReadonly},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := cfg.MCPModeForHost(Host{Tags: tt.tags}); got != tt.want {
				t.Fatalf("MCPModeForHost(%v) = %q, want %q", tt.tags, got, tt.want)
			}
		})
	}

	if err := cfg.ValidateMCPGroups(); err == nil {
		t.Fatal("ValidateMCPGroups deveria apontar o modo desconhecido")
	}
}

func TestMigrateConfigNaoInjetaExemplos(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "config.yaml")
	// Config mínimo do usuário, sem jump_hosts/users/proxy/hosts.
	content := "config:\n  default_user: deploy\nhosts: []\n"
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}
	if err := MigrateConfig(path); err != nil {
		t.Fatalf("MigrateConfig: %v", err)
	}
	data, _ := os.ReadFile(path)
	for _, exemplo := range []string{
		"production-jump", "staging-jump", "jump.production.example.com",
		"192.168.0.1:3128", "dns", "traefik", "ubuntu_id_rsa", "devops",
	} {
		if strings.Contains(string(data), exemplo) {
			t.Fatalf("migração injetou exemplo %q num config existente:\n%s", exemplo, data)
		}
	}
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("LoadConfig após migração: %v\n%s", err, data)
	}
	if len(cfg.Config.JumpHosts) != 0 || len(cfg.Config.User) != 0 || cfg.Config.Proxy != "" {
		t.Fatalf("config migrado ganhou acesso de exemplo: %+v", cfg.Config)
	}
	if cfg.Config.DefaultUser != "deploy" {
		t.Fatalf("valor do usuário foi alterado: %q", cfg.Config.DefaultUser)
	}
}
