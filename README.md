# sshControl (sc)

[![Latest Release](https://img.shields.io/github/v/release/alexeiev/sshControl?label=version&color=blue)](https://github.com/alexeiev/sshControl/releases/latest)
[![License](https://img.shields.io/github/license/alexeiev/sshControl?color=green)](https://github.com/alexeiev/sshControl/blob/main/LICENSE)
[![Go Version](https://img.shields.io/github/go-mod/go-version/alexeiev/sshControl)](https://go.dev/)
[![Build Status](https://img.shields.io/github/actions/workflow/status/alexeiev/sshControl/release.yml?branch%3Amain)](https://github.com/alexeiev/sshControl/actions)
[![CodeQL](https://github.com/alexeiev/sshControl/actions/workflows/codeql.yml/badge.svg?branch=main)](https://github.com/alexeiev/sshControl/actions/workflows/codeql.yml)
[![Downloads](https://img.shields.io/github/downloads/alexeiev/sshControl/total?color=orange)](https://github.com/alexeiev/sshControl/releases)

Gerenciador de conexões SSH escrito em Go com interface interativa (TUI) e modo CLI direto.

## Características

- 🚀 **Modo Interativo (TUI)**: Menu visual para seleção de hosts
- ⚡ **Modo Direto**: Conecte rapidamente via linha de comando
- 🔗 **Jump Hosts**: Suporte completo para conexões via bastion/jump hosts
- 🏷️ **Tags para Hosts**: Agrupe hosts por tags e execute comandos em lote por grupo
- 🌐 **Proxy Reverso**: Compartilhe proxy HTTP/HTTPS/FTP da máquina local com hosts remotos
- 📦 **Execução em Lote**: Execute comandos em múltiplos hosts simultaneamente, usando hosts diretos, tags ou arquivos texto
- 🔐 **Autenticação Flexível**: Suporte para chaves SSH, SSH Agent e senha
- 🔑 **Auto-Instalação de Chaves**: Instala automaticamente sua chave pública no servidor após primeira conexão
- 🔒 **Controle de Senha**: Flag `-a` para solicitar senha antecipadamente e `-P` para ler a senha da variável `SCPW` (⚠️ **inseguro**: a senha fica visível no ambiente do processo; prefira chave SSH ou agent)
- 🔢 **Seleção por Índice**: Usuários (`-u`) e jump hosts (`-j`) podem ser escolhidos pelo nome ou pelo índice exibido em `sc -s`
- 📝 **Auto-Criação de Hosts**: Salva automaticamente hosts não cadastrados no config.yaml
- 🧩 **Migração Automática do Config**: Novas chaves do template são adicionadas ao seu `config.yaml` sem alterar o que já existe
- 📁 **Cópia de Arquivos**: Transferência de arquivos via SFTP com suporte a múltiplos hosts
- 🚇 **Port Forward**: Encaminhe portas locais para remotas via túnel SSH (similar ao kubectl port-forward)
- 🧦 **Tunnel SOCKS5**: Proxy SOCKS5 local via jump host para navegar pela rede remota (similar ao `ssh -D`)
- 🔍 **Modo Debug**: Flag `-v` para exibir informações detalhadas da conexão e facilitar diagnósticos
- 🔄 **Auto-Atualização**: Atualize para a versão mais recente com um comando
- 🤖 **MCP para agentes de IA (`sc mcp`)**: Servidor MCP STDIO com ferramentas fechadas e auditadas; no Kubernetes, leitura readonly por namespace (sem secrets/exec/port-forward/delete) e escrita só com aprovação humana fora do canal

## Instalação

### Instalação Automática (Recomendado)

O script de instalação detecta automaticamente seu sistema operacional e arquitetura, baixa a versão correta e instala o binário:

```bash
curl -fsSL https://sshcontrol.alexeiev.me/install | bash
```

Ou usando a URL alternativa:
```bash
curl -fsSL https://raw.githubusercontent.com/alexeiev/sshControl/main/install.sh | bash
```

**Instalação customizada**:
```bash
# Instalar em diretório específico
curl -fsSL https://sshcontrol.alexeiev.me/install | bash -s -- --dir=$HOME/.local/bin

# Ver opções disponíveis
curl -fsSL https://sshcontrol.alexeiev.me/install | bash -s -- --help
```

O script automaticamente:
- Detecta seu OS (Linux/macOS) e arquitetura (amd64/arm64)
- Baixa a versão mais recente do GitHub
- Instala em `/usr/local/bin` (ou diretório especificado)
- Remove o atributo de quarentena no macOS (evita aviso de segurança)
- Verifica se a instalação foi bem-sucedida


### Compilar do Código Fonte

```bash
git clone https://github.com/alexeiev/sshControl.git
cd sshControl
make build
# Binários estarão em bin/amd64/sc e bin/arm64/sc
```

## Configuração

Na primeira execução, o sshControl cria automaticamente o arquivo de configuração em `~/.sshControl/config.yaml`.

Para manter configurações separadas, defina `SCCONFIG` com o caminho do arquivo desejado:

```bash
export SCCONFIG=/diretorio-local/config.yaml
sc -s

# Ou selecione um arquivo apenas para uma execução:
SCCONFIG=/diretorio-local/producao.yaml sc -s

# Volte ao arquivo padrão:
unset SCCONFIG
```

Quando `SCCONFIG` está definida e não está vazia, o arquivo indicado tem prioridade em todos os comandos. Se a variável estiver ausente ou vazia, o caminho padrão é usado. Caminhos relativos e caminhos iniciados por `~/` também são aceitos.

Se o arquivo escolhido não existir, seus diretórios e um template serão criados automaticamente. A migração de configuração e o salvamento de hosts com `auto_create` também usam esse arquivo. Erros ao acessar o caminho informado são exibidos sem recorrer ao arquivo padrão.

Os logs e o estado dos tunnels continuam em `~/.sshControl/tunnels`, independentemente de `SCCONFIG`.

### Exemplo de Configuração

```yaml
config:
  default_user: ubuntu
  auto_create: false          # Se true, salva hosts não cadastrados automaticamente
  dir_cp_default: ~/sshControl  # Diretório padrão para downloads via 'sc cp down'
  proxy: "192.168.0.1:3128"  # IP:PORT do proxy HTTP/HTTPS/FTP na máquina local
  proxy_port: 9999            # Porta local no host remoto para acessar o proxy
  users:
    - name: ubuntu
      ssh_keys:
        - ~/.ssh/id_rsa
        - ~/.ssh/id_ed25519
    - name: admin
      ssh_keys:
        - ~/.ssh/admin_key
  jump_hosts:
    - name: production-jump
      host: jump.production.example.com
      user: ubuntu
      port: 22
      local_port_socks: 4000      # Porta local do proxy SOCKS5 usada pelo 'sc tunnel' (opcional, padrão: 4000)
      routes:                     # Rotas criadas pelo 'sc tunnel' para alcançar o jump host (opcional, requer sudo)
        gateway: ""               # Equipamento que alcança a rede do jump host (ex: 192.168.1.36)
        networks: []              # Redes em CIDR (ex: [10.0.0.0/8]). Só aplica com gateway e networks preenchidos
    - name: staging-jump
      host: 10.20.0.10            # Alcançável apenas pela rota abaixo
      user: ubuntu
      port: 22
      local_port_socks: 4001      # Porta diferente para poder abrir os dois tunnels ao mesmo tempo
      routes:
        gateway: 192.168.1.36     # Ex.: a VPN do staging está conectada em outra máquina da rede
        networks: [10.20.0.0/16]

hosts:
  - name: webserver
    host: 192.168.1.50
    port: 22
    tags:
      - web
      - production
  - name: database
    host: 192.168.1.51
    port: 22
    tags:
      - db
      - production
  - name: app-server
    host: 10.0.1.100
    port: 22
    tags:
      - app
      - production
  - name: staging-web
    host: 10.0.2.50
    port: 22
    tags:
      - web
      - staging
```

> **Migração automática**: ao iniciar, o sshControl compara o seu `config.yaml` com o template da versão instalada e adiciona as chaves que estiverem faltando (ex.: `local_port_socks` e `routes` em jump hosts antigos), com valores vazios. Os exemplos do template (jump hosts, usuários, hosts e proxy de exemplo) **nunca** são injetados num config que já existe. Seus dados nunca são removidos ou sobrescritos.

## Uso

### Modo Interativo (TUI)

```bash
# Abre menu interativo
sc

# Menu com usuário específico (config.users[]), por nome ou índice
sc -u admin
sc -u2

# Menu com Jump Host
sc -j production-jump

# Menu com Proxy via SSH Reverso
sc -p
```

### Conexão Direta

```bash
# Conecta a host configurado
sc webserver

# Conecta a IP diretamente
sc 192.168.1.50

# Especifica usuário e porta
sc ubuntu@192.168.1.50:2222

# Via jump host (por nome)
sc -j production-jump webserver

# Via jump host (por índice)
sc -j 1 webserver

# Com proxy reverso habilitado
sc -p webserver

# Com jump host e proxy
sc -j production-jump -p webserver
```

### Execução de Comandos

**Host único**:
```bash
# Em host configurado
sc -c "uptime" webserver

# Em IP direto
sc -c "df -h" 192.168.1.50

# Com jump host
sc -j production-jump -c "systemctl status nginx" app-server

# Com senha vinda da variável de ambiente SCPW (sem prompt)
export SCPW='minha-senha'
sc -P -c "uptime" webserver
```

**Múltiplos hosts**:
```bash
# Em vários hosts configurados
sc -c "uptime" -l web1 web2 web3

# Mistura de hosts e IPs
sc -c "free -h" -l webserver 192.168.1.50 ubuntu@192.168.1.51

# Lendo hosts de um arquivo texto
sc -c "uptime" -l lista.txt

# Combina arquivo, tags e hosts na mesma execução
sc -c "hostname" -l lista.txt @web 10.10.10.10

# Via jump host
sc -j 1 -c "df -h" -l db1 db2 db3

# Solicitando senha antecipadamente (útil para automações)
sc -a -c "hostname" -l web1 web2 web3
```

O arquivo informado em `-l` pode conter hosts separados por vírgula, ponto e vírgula ou um por linha. Também é possível misturar aliases do `config.yaml`, IPs, conexões diretas como `user@host:porta` e tags (`@tag`) no mesmo arquivo.

**Usando Tags** (prefixo `@`):
```bash
# Executar em todos os hosts com tag "web"
sc -c "uptime" -l @web

# Executar apenas nos hosts que possuem TODAS as tags (interseção)
sc -c "df -h" -l @web @production

# Combinar tags com hosts específicos
sc -c "hostname" -l @production server1 192.168.1.100

# Com jump host
sc -j 1 -c "systemctl status nginx" -l @web
```

**Controle de Autenticação**:
```bash
# Sem -a/-P em múltiplos hosts: usa só chaves/agent, nunca pede senha (ideal para automações)
sc -c "uptime" -l web1 web2 web3

# Com -a: solicita senha uma vez antes de executar (quando chaves não estão instaladas)
sc -a -c "uptime" -l web1 web2 web3

# Com -P: usa a senha da variável SCPW, sem prompt (CI/CD, scripts)
SCPW="$SENHA" sc -P -c "uptime" -l web1 web2 web3
```

Veja a tabela completa em [Autenticação](#autenticação).

### Cópia de Arquivos (SFTP)

**Download de arquivos do servidor remoto**:
```bash
# Baixa arquivo para diretório padrão (dir_cp_default do config)
sc cp down webserver /var/log/app.log

# Baixa arquivo para diretório específico
sc cp down webserver /var/log/app.log ./logs/

# Baixa diretório recursivamente
sc cp down -r webserver /etc/nginx/ ./nginx-backup/

# Com jump host
sc cp down -j 1 db-prod /backup/dump.sql ./

# Usando ~ para home do usuário remoto
sc cp down webserver ~/app/config.yaml ./
```

**Upload de arquivos para servidor(es)**:
```bash
# Envia para o home do usuário remoto (~)
sc cp up ./config.yaml webserver

# Envia para diretório específico
sc cp up ./config.yaml /etc/app/ webserver

# Envia para múltiplos hosts em paralelo
sc cp up -l web1 web2 web3 ./script.sh /opt/scripts/ 

# Envia usando arquivo texto com a lista de hosts
sc cp up -l lista.txt ./script.sh /opt/scripts/

# Combina arquivo, tags e hosts na mesma chamada
sc cp up -l lista.txt @web app1 ./deploy.sh /opt/app/

# Envia diretório recursivamente
sc cp up -r ./dist/ /var/www/html/ webserver

# Com jump host e múltiplos hosts
sc cp up -l app1 app2 -j prod-jump ./app.jar /opt/app/

# Usuário de índice 1 e jump host de índice 2, antes do subcomando
sc -j2 -u1 cp up /tmp/test.up 100.64.2.11

# Usando tags
sc cp up -l @web ./deploy.sh /opt/
```

**Flags do comando cp**:
- `-r, --recursive`: Copia diretórios recursivamente
- `-l, --list`: Envia para múltiplos hosts (apenas `up`)
- `-j, --jump <jump>`: Usa jump host
- `-u, --user <user>`: Usa usuário específico (nome ou índice)
- `-a, --ask-password`: Solicita senha antes
- `-P, --env-password`: Usa a senha da variável de ambiente `SCPW`
- `-v, --verbose`: Modo debug (informações detalhadas da conexão)

As flags de conexão (`-u`, `-j`, `-a`, `-P`, `-v` e `-i`) podem ser usadas antes ou depois do subcomando SSH. As opções próprias de cópia ficam após `cp`: `sc cp -r up ...`; `-l` deve ficar após `up`: `sc cp up -l ...`.

Em `cp up`, `cp down` e `port-forward`, um IP ou hostname sem `usuario@` mantém o usuário escolhido por `-u`, por `default_user` ou pelo primeiro usuário configurado. Quando o destino inclui `usuario@host`, esse usuário explícito tem prioridade. No `tunnel`, `-u` sobrepõe o usuário do jump host.

### Saída das operações

Comandos remotos e transferências usam o mesmo template: cabeçalho da operação, detalhes do jump host quando usado, blocos com o usuário efetivamente utilizado em cada host, `✅` ou `❌` e resumo de sucessos, falhas e duração total. Comandos mostram o exit code; cópias mostram o tempo por host e o caminho transferido.

```text
🚀 Enviando /tmp/test.up para 2 host(s)
   via Jump Host: backup-jump (ubuntu@192.168.1.203:22)

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
✅ User: ubuntu Host: 100.64.2.11 (Tempo: 0.8s)
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Caminho: /tmp/test.up (46B)

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
✅ User: ubuntu Host: 100.64.2.12 (Tempo: 0.8s)
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Caminho: /tmp/test.up (46B)

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
📊 Resumo: 2 sucesso(s), 0 falha(s), 2 total | ⏱️  Tempo: 0.80s
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
```

As cópias na CLI exibem os resultados ao terminar, sem linhas de progresso intercaladas. Comandos remotos únicos mantêm stdout e stderr em tempo real e mostram o relatório final em seguida. Sessões interativas e logs de tráfego continuam em tempo real; os painéis de port forwarding e tunnels usam os mesmos separadores.

### Verificação das chaves dos servidores SSH

O sshControl valida a identidade dos servidores e dos jump hosts usando `~/.ssh/known_hosts`, no formato OpenSSH. Esse arquivo é compartilhado com o SSH convencional e permanece no mesmo caminho quando `SCCONFIG` aponta para outro YAML.

Na negociação da chave, prioriza os algoritmos já cadastrados para aquele host. Para servidores novos, prefere Ed25519, com alternativas ECDSA e RSA/SHA-2 quando necessário, seguindo a preferência do OpenSSH entre os algoritmos suportados. Assim, entradas Ed25519 criadas pelo OpenSSH e entradas ECDSA já salvas pelo `sc` continuam válidas. A escolha é independente para o destino e para o jump host.

- Chave conhecida: conecta normalmente.
- Servidor desconhecido: aceita e salva a chave automaticamente, exibindo seu fingerprint. Funciona também sem terminal, em execução ou upload em lote e em túneis em background.
- Chave diferente da cadastrada: recusa a conexão por padrão.

Após verificar a identidade do servidor, use a flag global `-i, --ignore-host-key` para permitir uma chave divergente somente naquela execução:

```bash
sc -i webserver
sc --ignore-host-key -c "uptime" -l @web
sc cp down -i webserver /var/log/app.log ./
sc port-forward --ignore-host-key db-server 3307:3306
sc tunnel --ignore-host-key -j 1
```

A flag vale para o destino e para o jump host. A divergência continua sendo exibida como aviso, e a chave registrada não é substituída. Ela não ignora chaves revogadas ou certificados inválidos. Para uma troca permanente, confira o fingerprint por um canal confiável e remova a entrada antiga do `known_hosts`; a próxima conexão cadastrará a nova chave automaticamente.

### Modo Debug (Verbose)

Use a flag `-v` para exibir informações detalhadas da conexão, útil para diagnosticar problemas de autenticação, rede ou configuração:

```bash
# Conexão direta com debug
sc -v webserver

# Comando remoto com debug
sc -v -c "uptime" webserver

# Com jump host
sc -v -j 1 webserver

# Múltiplos hosts
sc -v -c "uptime" -l @web

# SFTP com debug
sc cp down -v webserver /var/log/app.log ./

# Port forward com debug
sc port-forward -v webserver 8080:80
```

**Exemplo de saída** (trecho):
```
[DEBUG] Iniciando conexão interativa
[DEBUG] Usuário: ubuntu
[DEBUG] Host: 192.168.1.50:22
[DEBUG] Criando configuração SSH...
[DEBUG] Chave SSH: /home/voce/.ssh/id_rsa ... OK
[DEBUG] Chave SSH: /home/voce/.ssh/id_ed25519 ... falha ao ler arquivo: open /home/voce/.ssh/id_ed25519: no such file or directory
[DEBUG] SSH_AUTH_SOCK: /tmp/ssh-XXXXabc/agent.1234
[DEBUG] SSH Agent: disponível
[DEBUG] Senha: interativa (será solicitada se necessário)
[DEBUG] Métodos de autenticação: [publickey (1 chave(s)), agent, password (interativa)]
[DEBUG] Conectando diretamente a 192.168.1.50:22...
[DEBUG] Conexão direta estabelecida
[DEBUG] Conexão SSH estabelecida com sucesso
[DEBUG] Chave pública carregada: /home/voce/.ssh/id_rsa.pub
[DEBUG] Verificando instalação de 1 chave(s) pública(s) no servidor...
[DEBUG] Todas as chaves públicas configuradas já estão instaladas no servidor
[DEBUG] Criando sessão SSH...
[DEBUG] Solicitando PTY (xterm-256color, 120x40)
[DEBUG] Iniciando sessão interativa...
```

### Comandos Úteis

```bash
# Listar usuários, jump hosts e servidores cadastrados (com índices)
sc -s

# Listar apenas os usuários com seus índices
sc -s @users

# Listar servidores filtrados por tag
sc -s @ansible
sc -s @production
sc -s @web @production   # hosts com as duas tags

# Verificar versão
sc -V
sc --version

# Atualizar para versão mais recente
sc update
# Ou com sudo se instalado em /usr/local/bin
sudo sc update

# Port forward (túnel SSH)
sc port-forward webserver 8080:80

# Manual completo com exemplos detalhados
sc man

# Ajuda rápida
sc --help
```

## Características Detalhadas

### Auto-Instalação de Chaves SSH

O sshControl automatiza a instalação de chaves públicas SSH nos servidores remotos, eliminando a necessidade de usar `ssh-copy-id` manualmente.

**Como Funciona**:

1. **Validação**: Ao conectar, verifica se os arquivos `.pub` existem para as chaves privadas do usuário em uso (apenas o usuário efetivo da conexão)
2. **Após autenticar**: Em toda conexão bem-sucedida (senha, chave ou agent), automaticamente:
   - Lê os arquivos `.pub` de **todas** as chaves configuradas para o usuário
   - Verifica via SFTP se cada chave já existe no `~/.ssh/authorized_keys` do servidor
   - Adiciona apenas as chaves ausentes, sem executar comandos no shell remoto
3. **Próximas Conexões**: Autentica automaticamente via chave SSH (sem senha)

A instalação é silenciosa: nada é exibido quando dá certo. Use `-v` para acompanhar (`Instalando 1 chave(s) pública(s) ausente(s)...`). Se a instalação falhar, a conexão continua normalmente (em conexões a um único host, um aviso é exibido).

**Exemplo Prático**:

```bash
# Primeira vez conectando ao servidor (sem chave instalada)
sc -a webserver
# Password for ubuntu@192.168.1.50: ********
# (a chave pública é instalada em ~/.ssh/authorized_keys e a sessão abre)

# Próximas conexões já usam a chave (sem senha)
sc webserver
# 🔗 Conectando...
#    ubuntu@192.168.1.50 (key: /home/voce/.ssh/id_rsa)
```

**Avisos**:

Se o arquivo `.pub` não existir, você verá um aviso:
```
⚠️  Aviso: Chave pública não encontrada para usuário 'ubuntu': ~/.ssh/id_rsa.pub (auto-instalação desabilitada)
```

**Importante**:
- Funciona em **modo interativo**, **modo direto** e **múltiplos hosts**
- Requer autenticação bem-sucedida primeiro (senha, agent, etc.)
- Não sobrescreve chaves existentes, apenas adiciona
- Define permissões corretas automaticamente (700 para `.ssh`, 600 para `authorized_keys`)

### Tags para Hosts

Organize seus hosts em grupos usando tags para facilitar a execução de comandos em lote.

**Configuração**:

```yaml
hosts:
  - name: web1
    host: 192.168.1.10
    port: 22
    tags: 
      - web
      - production
      - nginx
  - name: web2
    host: 192.168.1.11
    port: 22
    tags: 
      - web
      - production
      - nginx
  - name: db-master
    host: 192.168.1.20
    port: 22
    tags: 
      - db
      - production
      - mysql
  - name: db-replica
    host: 192.168.1.21
    port: 22
    tags: 
      - db
      - production
      - mysql
  - name: staging-web
    host: 10.0.1.10
    port: 22
    tags: 
      - web
      - staging
```

**Uso com Tags**:

```bash
# Executar em todos os hosts com tag "web"
sc -c "nginx -t" -l @web

# Executar apenas nos hosts que têm as duas tags (interseção)
sc -c "df -h" -l @web @production

# Combinar tags com hosts específicos
sc -c "uptime" -l @production monitoring-server

# Apenas hosts de produção
sc -c "systemctl status nginx" -l @production

# Reiniciar MySQL em todos os servidores de banco
sc -c "systemctl restart mysql" -l @mysql
```

**Filtro na TUI**:

No modo interativo, pressione `/` e digite o nome de uma tag para filtrar os hosts:

```
> production
```

Mostrará apenas hosts que possuem a tag "production".

Vários termos separados por espaço são combinados (todos devem coincidir). Use `@tag` para exigir a tag exata:

```
> @web @production
```

**Listagem e Filtro por Tags**:

O comando `sc -s` exibe as tags de cada host. Use `sc -s @tag` para filtrar:

```bash
# Lista todos os servidores
sc -s

# Lista apenas servidores com tag "web"
sc -s @web

# Lista apenas servidores com tag "production"
sc -s @production

# Lista apenas servidores que possuem as tags "web" E "production"
sc -s @web @production
```

> Ao informar mais de uma tag (em `sc -s`, `-l`, `sc cp up -l` ou dentro de arquivos de lista), apenas os hosts que possuem **todas** as tags são selecionados. Hosts informados diretamente (nome, IP ou `user@host:porta`) continuam sendo sempre incluídos.

Exemplo de saída:
```
📋 Servidores com tag 'web':
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Nome                 Host:Porta                Tags
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
web1                 192.168.1.10:22           web, production, nginx
web2                 192.168.1.11:22           web, production, nginx
```

**Casos de Uso**:

1. **Ambientes**: Separe hosts por ambiente (`production`, `staging`, `development`)
2. **Serviços**: Agrupe por tipo de serviço (`web`, `db`, `cache`, `queue`)
3. **Aplicações**: Identifique a aplicação (`nginx`, `mysql`, `redis`)
4. **Regiões**: Organize por localização (`us-east`, `eu-west`, `sa-east`)

### Auto-Criação de Hosts

O sshControl pode salvar automaticamente hosts não cadastrados no arquivo de configuração. Isso é útil para manter um registro de todos os servidores que você acessa.

**Configuração**:

```yaml
config:
  auto_create: true  # Habilita auto-criação de hosts
```

**Como Funciona**:

1. Quando você conecta a um host não cadastrado (por IP ou hostname direto)
2. Se `auto_create: true`, o host é salvo automaticamente após conexão bem-sucedida
3. O host recebe a tag `autocreated` para identificação
4. Uma mensagem é exibida solicitando que você finalize a configuração

**Exemplo**:

```bash
# Conecta a um host não cadastrado
sc 192.168.1.100

# Após a sessão SSH, se auto_create estiver habilitado:
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# ✅ Host adicionado automaticamente ao config.yaml:
#    name: 192.168.1.100
#    host: 192.168.1.100
#    port: 22
#    tags: [autocreated]
#
# 📝 Finalize a configuração do host editando o arquivo:
#    ~/.sshControl/config.yaml
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
```

**Comportamento da Tag `autocreated`**:

- Hosts com esta tag **NÃO aparecem** no menu interativo (TUI)
- Hosts **aparecem normalmente** na listagem `sc -s`
- Você pode executar comandos usando `@autocreated`:
  ```bash
  sc -c "uptime" -l @autocreated
  ```
- Após configurar o host (adicionar nome amigável, outras tags), remova a tag `autocreated`

**Múltiplos Hosts**:

A auto-criação também funciona em modo múltiplos hosts:

```bash
sc -c "hostname" -l 192.168.1.10 192.168.1.11 192.168.1.12

# Após execução bem-sucedida, todos os hosts novos são salvos
```

### Jump Hosts

Configure múltiplos jump hosts e use-os por nome ou índice:

```yaml
config:
  jump_hosts:
    - name: production-jump  # índice 1
      host: bastion1.prod.com
      user: ubuntu
      port: 22
    - name: staging-jump     # índice 2
      host: bastion.staging.com
      user: ubuntu
      port: 22
      local_port_socks: 4001 # opcional: porta do proxy SOCKS5 (ver "Tunnel SOCKS5")
```

```bash
# Por nome
sc -j production-jump webserver

# Por índice
sc -j 1 webserver
```

### Usuários por Nome ou Índice

Assim como os jump hosts, os usuários de `config.users` podem ser escolhidos pelo nome ou pelo índice (1-based). Um valor só é tratado como índice quando é inteiramente numérico (`2fa` é resolvido como nome).

```bash
# Lista os usuários com seus índices
sc -s @users

# Por nome
sc -u admin webserver

# Por índice (com ou sem espaço)
sc -u 2 webserver
sc -u2 webserver
```

### Proxy Reverso

O sshControl permite compartilhar um proxy HTTP/HTTPS/FTP da sua máquina local com hosts remotos através de um tunnel SSH reverso. Isso é útil quando hosts remotos não têm acesso direto à internet mas precisam acessar recursos externos.

**Configuração do Proxy**:

```yaml
config:
  proxy: "192.168.0.1:3128"  # Endereço do proxy na máquina local
  proxy_port: 9999            # Porta que será aberta no host remoto
```

**Como Usar**:

```bash
# Conectar com proxy habilitado
sc -p webserver

# Com jump host e proxy
sc -j production-jump -p app-server

# Modo interativo com proxy
sc -p

# Com comando remoto (-c), inclusive em lote (-l): o forwarding fica
# ativo durante o comando
sc -p -c 'export {https,http,ftp}_proxy=http://127.0.0.1:9999; curl -I https://exemplo.com' webserver
sc -p -c 'curl -x http://127.0.0.1:9999 -I https://exemplo.com' -l @web
```

Se o forwarding não puder ser ativado, o `sc` avisa claramente em stderr
que o proxy **não** está ativo e segue sem ele — nunca ignora o `-p` em
silêncio.

**No Host Remoto**:

Após conectar com `-p`, configure as variáveis de ambiente para usar o proxy:

```bash
export https_proxy=http://127.0.0.1:9999
export http_proxy=http://127.0.0.1:9999
export ftp_proxy=http://127.0.0.1:9999

# ou apenas
export {https,http,ftp}_proxy=http://127.0.0.1:9999

# Testar
curl -I http://google.com
```

**Importante**:
- O tunnel permanece ativo durante toda a sessão SSH
- Com jump host, o proxy é configurado apenas no host final (target), não no jump host
- O proxy deve estar acessível a partir da máquina onde você executa o `sc`

### Port Forward (Túnel SSH)

O sshControl permite encaminhar uma porta local para uma porta remota através de um túnel SSH, similar ao `kubectl port-forward` ou `ssh -L`.

**Sintaxe**:

```bash
sc port-forward [flags] <host> <local_port:remote_port>
```

**Exemplos**:

```bash
# Encaminha porta local 8080 para porta remota 80
sc port-forward webserver 8080:80

# Acessa MySQL remoto (3306) via porta local 3307
sc port-forward db-server 3307:3306

# Via jump host
sc port-forward -j production-jump db-prod 5433:5432

# Com usuário específico
sc port-forward -u deploy app-server 9000:8080

# Solicita senha antes de conectar
sc port-forward -a webserver 8080:80
```

**Características**:

- **Logs em tempo real**: Mostra cada conexão com origem e bytes enviados/recebidos
- **Estatísticas da sessão**: Ao encerrar (Ctrl+C), exibe total de conexões e bytes
- **Escuta em todas as interfaces** (`0.0.0.0`): outras máquinas da sua rede também podem usar a porta local
- **Suporte completo**: Jump hosts (`-j`), usuário específico (`-u`), senha (`-a` ou `-P`), debug (`-v`)

**Exemplo de saída**:

```
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
🚇 Port Forward Ativo
   Local:  0.0.0.0:8080
   Remoto: 127.0.0.1:80 (via 192.168.1.50)
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

Pressione Ctrl+C para encerrar...

📋 Log de conexões:
────────────────────────────────────────────────────────────────
[14:32:15] #1 ✅ Conexão de 127.0.0.1:52341
[14:32:18] #1 🔚 Encerrada (↑1.2 KB ↓4.5 KB)
[14:33:01] #2 ✅ Conexão de 127.0.0.1:52342
...
```

**Casos de Uso**:

1. **Acesso a bancos de dados**: Conecte-se a MySQL/PostgreSQL remotos via localhost
2. **APIs internas**: Acesse APIs que só estão disponíveis na rede interna
3. **Dashboards**: Acesse interfaces web de monitoramento (Grafana, Kibana, etc.)
4. **Debug**: Conecte debuggers a aplicações remotas

### Tunnel SOCKS5 (Proxy via Jump Host)

O comando `sc tunnel` abre um tunnel SSH com um jump host e disponibiliza um proxy **SOCKS5** local. Com ele, o navegador (ou qualquer aplicação com suporte a SOCKS5) acessa a rede remota como se estivesse no jump host, similar ao `ssh -D`.

**Sintaxe**:

```bash
sc tunnel -j <jump_host> [flags]
```

**Exemplos**:

```bash
# Abre o tunnel em background via jump host de índice 1 (localhost:4000)
sc tunnel -j 1

# Usa o jump host pelo nome e uma porta local específica
sc tunnel -j production-jump --port 5000

# Roda em foreground mostrando o tráfego (Ctrl+C encerra)
sc tunnel -j 1 -v

# Solicita senha / usa senha da variável SCPW / usa outro usuário
sc tunnel -j 1 -a
sc tunnel -j 1 -P
sc tunnel -j 1 -u devops

# Lista os tunnels ativos
sc tunnel status

# Encerra o tunnel de um jump host, ou todos
sc tunnel stop -j 1
sc tunnel stop
```

**Porta local do proxy** (em ordem de prioridade):

1. Flag `--port`
2. Campo `local_port_socks` do jump host no `config.yaml`
3. Padrão: `4000`

```yaml
config:
  jump_hosts:
    - name: production-jump
      host: bastion1.prod.com
      user: ubuntu
      port: 22
      local_port_socks: 4000   # opcional
```

**Configurando o navegador**:

- Proxy SOCKS5: `localhost` porta `4000` (ou a porta escolhida)
- No Firefox, marque **"Proxy DNS ao usar SOCKS v5"** para que os nomes sejam resolvidos no jump host (permite acessar hosts internos pelo nome)
- Teste via terminal: `curl --socks5-hostname localhost:4000 https://ifconfig.me`

**Características**:

- **Background por padrão**: o comando retorna assim que o tunnel está aberto; o log fica em `~/.sshControl/tunnels/<jump>.log`
- **Foreground com `-v`**: exibe cada conexão (origem → destino, bytes e duração) e estatísticas ao encerrar
- **Escuta apenas em `127.0.0.1`**: o proxy não fica exposto para outras máquinas da rede
- **Keepalive**: a conexão SSH é mantida ativa; se cair, o tunnel é encerrado e o `sc tunnel status` deixa de listá-lo
- **Um tunnel por jump host**: tentar abrir outro no mesmo jump host informa o tunnel já ativo
- **Autenticação**: em background não há prompt de senha; se a chave SSH não estiver instalada, use `-a` ou `-P`

**Rotas para alcançar o jump host**:

Quando o jump host só é alcançável através de outro equipamento da rede local (ex.: a VPN está conectada em outra máquina), configure `routes` no jump host. Com `gateway` e `networks` preenchidos, o `sc tunnel` cria as rotas antes de abrir o tunnel e as remove quando ele é encerrado.

```yaml
config:
  jump_hosts:
    - name: main-jump
      host: 10.177.165.25
      user: ubuntu
      port: 22
      local_port_socks: 4000
      routes:
        gateway: 192.168.1.36      # Equipamento que alcança a rede do jump host
        networks: [10.0.0.0/8]     # Redes em CIDR (um IP sem máscara vira /32)
```

- Os comandos usados são `route -n add -net <rede> <gateway>` (macOS) e `ip route add <rede> via <gateway>` (Linux), executados com `sudo` (a senha do sudo pode ser solicitada)
- Rotas que já existiam antes do tunnel são mantidas e **não** são removidas no encerramento
- Se alguma rota falhar, as já criadas são desfeitas e o tunnel não é aberto; o mesmo vale se a conexão SSH falhar
- `sc tunnel stop` remove as rotas; em foreground (`-v`), elas são removidas ao pressionar Ctrl+C
- Se o tunnel cair sozinho, ele tenta remover as rotas sem solicitar senha; se não conseguir, `sc tunnel status` mostra as rotas pendentes e `sc tunnel stop -j <jump>` as remove

### Autenticação

Ordem de tentativa de autenticação:
1. Chaves SSH (todas as chaves do usuário no config, em sequência)
2. SSH Agent (se disponível)
3. Senha (vinda de `-P`, de `-a` ou solicitada interativamente)

**Quando a senha é solicitada**:

| Modo | Sem `-a`/`-P` | Com `-a` | Com `-P` |
|------|---------------|----------|----------|
| Host único (`sc host`, `sc -c "..." host`) | Pedida no terminal se as chaves falharem | Pedida antes de conectar | Lida de `SCPW` |
| Múltiplos hosts (`-l`) e `sc cp` | Nunca pedida: só chaves e agent | Pedida uma vez, usada em todos os hosts | Lida de `SCPW` |
| `sc tunnel` em background | Nunca pedida | Pedida antes de abrir o tunnel | Lida de `SCPW` |

**Flag `-a` (`--ask-password`)**: solicita a senha antes de tentar conectar.

```bash
sc -a webserver
sc -a -c "uptime" -l web1 web2 web3
```

**Flag `-P` (`--env-password`)**: lê a senha da variável de ambiente `SCPW`, sem nenhum prompt. Tem precedência sobre `-a` e interrompe a execução com erro se `SCPW` não estiver definida ou estiver vazia. Disponível em todos os modos: conexão direta, comando único, múltiplos hosts, `sc cp`, `sc port-forward` e `sc tunnel`.

> ⚠️ **`SCPW` é inseguro.** A senha fica visível no ambiente do processo:
> outros processos do mesmo usuário podem lê-la (ex.: `/proc/<pid>/environ`
> no Linux) e ela vaza fácil para histórico de shell, logs e variáveis de
> CI. Prefira chave SSH ou SSH agent. Se precisar de `-P`, use senha vinda
> de um secret, com vida curta, em automação descartável. O `sc mcp` nunca
> usa `SCPW`.

```bash
export SCPW='minha-senha'
sc -P -c "uptime" webserver
sc -P -c "df -h" -l @production
sc cp up -P -l @web ./deploy.sh /opt/
```

**Casos de Uso**:

1. **Automações/Scripts**: prefira `-l`, que nunca abre prompt de senha (hosts sem chave falham e aparecem no resumo), ou `-P` com a senha em `SCPW`
   ```bash
   sc -c "uptime" -l web1 web2 web3        # só chaves/agent, sem prompt
   SCPW="$SENHA" sc -P -c "uptime" -l @web # CI/CD com senha de um secret
   ```
   > Em host único sem `-a`/`-P`, a senha é pedida no terminal se as chaves falharem, o que interrompe um loop como `for h in ...; do sc -c "uptime" $h; done`.

2. **Primeira Conexão**: Use `-a` quando as chaves ainda não estão instaladas
   ```bash
   # Solicita senha uma vez, instala as chaves, próximas conexões sem senha
   sc -a -c "hostname" -l server1 server2 server3
   ```

3. **Servidores Sem Chave**: Use `-a` (interativo) ou `-P` (automação)
   ```bash
   sc -a production-db
   ```

### Execução Paralela

O modo múltiplos hosts (`-l`) executa comandos simultaneamente:

```bash
sc -c "uptime" -l server1 server2 server3 server4
```

Exibe resultados organizados com:
- ✅ Sucesso ou ❌ Falha por host
- Exit code de cada comando
- Tempo total de execução
- Resumo com contadores

### Cópia de Arquivos (SFTP)

O sshControl permite transferir arquivos entre a máquina local e servidores remotos via SFTP.

**Configuração**:

```yaml
config:
  dir_cp_default: ~/sshControl  # Diretório padrão para downloads
```

**Download (`sc cp down`)**:

Baixa arquivos ou diretórios do servidor remoto para a máquina local.

```bash
# Sintaxe
sc cp down [flags] <host> <caminho_remoto> [destino_local]

# Se destino_local não for especificado, usa dir_cp_default do config
sc cp down webserver /var/log/app.log

# Baixar diretório recursivamente
sc cp down -r webserver /etc/nginx/ ./backup/
```

**Upload (`sc cp up`)**:

Envia arquivos ou diretórios para servidor(es) remoto(s).

```bash
# Sintaxe - Host único
sc cp up [flags] <arquivo_local> [destino_remoto] <host>

# Sintaxe - Múltiplos hosts (hosts vêm após -l)
sc cp up -l [flags] <hosts...> <arquivo_local> [destino_remoto]

# Se destino_remoto não for especificado, usa o home do usuário (~)
sc cp up ./config.yaml webserver

# Enviar para múltiplos hosts (hosts após -l)
sc cp up -l web1 web2 web3 ./script.sh /opt/

# Enviar diretório recursivamente
sc cp up -r ./dist/ /var/www/html/ webserver
```

**Características**:

- **Barra de progresso**: Exibe progresso em tempo real durante transferências
- **Múltiplos hosts**: Upload simultâneo para vários servidores com `-l`
- **Recursivo**: Copia diretórios completos com `-r`
- **Jump hosts**: Suporte total a conexões via bastion com `-j`
- **Expansão de `~`**: Detecta e corrige automaticamente a expansão do shell local

**Nota sobre `~`**:

Quando você usa `~` no caminho remoto, o shell local pode expandir para seu home local. O sshControl detecta isso automaticamente e converte para o home do usuário remoto:

```bash
# Mesmo que o shell expanda ~/logs para /Users/seu_usuario/logs,
# o sshControl converte para /home/ubuntu/logs no servidor
sc cp down webserver ~/logs/app.log ./
```

### Servidor MCP restrito para agentes de IA (`sc mcp`)

O `sc mcp` sobe um servidor MCP via stdio para agentes de IA acessarem
hosts **sem ver senha, chave, IP ou usuário**: só apelidos e ferramentas
fechadas. É um caminho separado do uso pessoal, com travas por construção:

- **Política por grupo/tag** no bloco `mcp:` do `config.yaml`. Sem
  política, o host nasce `denied` e invisível; `readonly` só lê;
  `readwrite-approved` escreve apenas ação nomeada com aprovação humana
  fora do canal. Com várias tags, vale o modo mais restritivo.
- **Ferramentas**: `list_hosts` (apelido, tags e modo), `run_readonly`
  (allowlist: `uptime`, `df`, `free`, `hostname`, `systemctl-status`,
  `journalctl-tail` com parâmetros validados) e `run_approved`
  (`systemctl-restart`/`start`/`stop`, `touch-marker`). Sem shell livre,
  sem sudo, sem túnel, sem update, sem instalar chave.
- **Aprovação fora do canal**: para escrever, o operador cria no terminal
  dele um arquivo local `0600`, de uso único e validade curta (padrão:
  `mcp-approval.json` ao lado do `config.yaml`, validade máxima padrão de
  10 min), amarrado a host + ação + serviço exatos:
  `{"host":"web1","action":"systemctl-restart","service":"nginx","approved_by":"voce","expires":<unix>}`.
  Sem aprovação válida, a escrita é negada.
- **Autenticação** só por chave do config e/ou SSH agent. `SCPW` é
  ignorado, não há prompt de senha e a verificação de host key é sempre
  estrita: host sem chave cadastrada no `known_hosts` é recusado (sem
  TOFU, `--ignore-host-key` não vale aqui).
- **Auditoria** de toda chamada (permitida ou negada) em JSONL encadeado
  por hash (padrão: `mcp-audit.log` ao lado do `config.yaml`, `0600`), com
  timestamp, origem (processo/pid/usuário/máquina/IP de origem), task e
  LLM (`SC_MCP_TASK`/`SC_MCP_LLM`), ferramenta, alvo (IP só no log),
  ação, decisão/aprovador, exit code e duração. Sem auditoria gravável,
  nada executa. stdout é só o protocolo; logs vão para stderr.
- Um processo por `SCCONFIG`: trocar de ambiente é outro processo, outro
  config, outra política. O `sc mcp` não cria config de exemplo nem migra
  o seu config.

#### Templates nomeados, categorias e níveis de acesso

Em vez de comando solto, o agente escolhe um **template** do catálogo
(`list_templates` / `run_template`): finalidade nomeada, comandos/ações
fixos e só parâmetros tipados e validados. Categorias: `analise`,
`diagnostico`, `implantacao`, `atualizacao`, `manutencao`. Níveis:

| Nível | Significado | Aprovação |
|---|---|---|
| 1 | Leitura (saúde, estado) | não |
| 2 | Leitura sensível (logs) | não |
| 3 | Escrita nomeada | fora do canal, uso único |
| 4 | Escrita crítica | reforçada: `confirmacao` exata no arquivo de aprovação + dry-run antes |

| Template | Alvo | Categoria | Nível | Parâmetros |
|---|---|---|---|---|
| `saude-host` | ssh | analise | 1 | — |
| `disco-memoria` | ssh | analise | 1 | — |
| `servicos-falhando` | ssh | diagnostico | 1 | — |
| `status-servico` | ssh | diagnostico | 1 | `service` |
| `logs-recentes` | ssh | diagnostico | 2 | `unit?`, `lines?`, `since?` (15min/1h/6h/24h/7d), `prioridade?` |
| `reiniciar-servico` | ssh | manutencao | 3 | `service` |
| `saude-deploy` | k8s | analise | 1 | `deployment` |
| `saude-namespace` | k8s | analise | 1 | — |
| `pods-problematicos` | k8s | diagnostico | 1 | — |
| `logs-pod` | k8s | diagnostico | 2 | `pod`, `container?`, `lines?`, `previous?` |
| `rollout-restart` | k8s | implantacao | 3 | `deployment` |
| `scale-faixa` | k8s | atualizacao | 3 | `deployment`, `replicas` |
| `aplicar-manifesto-revisado` | k8s | implantacao | 4 | `manifesto` (nome lógico) |
| `atualizar-imagem-deploy` | k8s | atualizacao | 4 | `deployment`, `container`, `imagem` |
| `gitlab-pipeline-status` | gitlab | analise | 1 | `projeto`, `ref?` |
| `gitlab-jobs-falhando` | gitlab | diagnostico | 1 | `projeto`, `pipeline` |
| `gitlab-retry-pipeline` | gitlab | manutencao | 3 | `projeto`, `pipeline` |
| `harbor-repositorios` | harbor | analise | 1 | `projeto` |
| `harbor-tags-recentes` | harbor | analise | 1 | `projeto`, `repositorio` |
| `harbor-vulnerabilidades` | harbor | diagnostico | 2 | `projeto`, `repositorio`, `referencia` |
| `harbor-quota` | harbor | analise | 1 | `projeto` |
| `argocd-app-status` | argocd | analise | 1 | `app` |
| `argocd-app-diff` | argocd | diagnostico | 2 | `app` |
| `argocd-historico` | argocd | analise | 1 | `app` |
| `argocd-sync` | argocd | implantacao | 4 | `app` |

`saude-host` inclui carga (`/proc/loadavg`) e top 5 processos por memória;
`disco-memoria` filtra filesystems reais e inclui inodes (`df -i`);
`reiniciar-servico` confere `is-active` depois; `saude-deploy` lista os
pods do deployment; `pods-problematicos` não marca Job concluído e traz
events de CrashLoop/OOMKilled; escrita k8s nível 3-4 confere
`rollout status` depois. `atualizar-namespace` virou
`atualizar-imagem-deploy` (atualiza um deployment, não o namespace
inteiro); o nome antigo continua aceito como alias em `run_template` e na
política, mas o catálogo só mostra o nome atual.

A política por grupo/namespace referencia templates, categorias e o nível
máximo (`max_level`). Padrão: `readonly` até nível 2 (produção só análise
1-2), `readwrite-approved` até 3 (laboratório); nível 4 só em grupo nomeado
com `max_level: 4` explícito, nunca em produção. Template fora da política
é negado e auditado (a auditoria ganha `template`, `categoria` e `nivel`).

```yaml
mcp:
  groups:
    producao:    {mode: readonly, categories: [analise]}          # só saúde
    laboratorio: {mode: readwrite-approved}                       # até nível 3
    implantacao: {mode: readwrite-approved, max_level: 4,
                  templates: [aplicar-manifesto-revisado, atualizar-imagem-deploy]}
```

No Kubernetes, os mesmos campos vão na política do namespace em
`mcp-k8s.yaml` (mais `manifests_dir` no contexto para o manifesto revisado
pelo nome lógico). Aprovação de template nível 4, exemplo:
`{"context":"lab","namespace":"laboratorio","template":"atualizar-imagem-deploy","name":"web","confirmacao":"atualizar-imagem-deploy:laboratorio/web","approved_by":"voce","expires":<unix>}`.

`run_readonly`/`run_approved` e as ferramentas `k8s_*` continuam valendo
(compatibilidade); template é o caminho recomendado para o agente.

#### Templates CI/CD: GitLab, Harbor e Argo CD

Os templates `gitlab-*`, `harbor-*` e `argocd-*` seguem o mesmo modelo:
categoria, nível, política por **ambiente** e auditoria completa. Leitura
nível 1-2; escrita (`gitlab-retry-pipeline` nível 3, `argocd-sync` nível 4)
só com aprovação fora do canal, e ambiente de produção
(`prod`/`producao`/`production`) é sempre somente leitura, mesmo se o
config disser o contrário.

Endpoint e credencial ficam só onde o processo alcança: `token_env`
(variável de ambiente) ou `token_file` (arquivo `0600`), nunca valor no
config nem no contexto do agente. GitLab usa `PRIVATE-TOKEN`, Argo CD
`Bearer` e Harbor Basic `usuario:segredo` de conta robô. `escopos` é a
lista fechada de projetos/apps por serviço; fora dela, negado e auditado.
A saída é resumo sanitizado e truncado, sem endpoint nem token.

```yaml
mcp:
  cicd:
    - name: laboratorio
      mode: readwrite-approved
      gitlab: {endpoint: https://gitlab.exemplo.com, token_env: SC_MCP_GITLAB_TOKEN,
               escopos: [grupo/app]}
      harbor: {endpoint: https://harbor.exemplo.com, token_env: SC_MCP_HARBOR_ROBOT,
               escopos: [laboratorio]}
      argocd: {endpoint: https://argocd.exemplo.com, token_file: ~/.sshControl/argocd.token,
               escopos: [web]}
    - name: producao
      mode: readonly
      argocd: {endpoint: https://argocd.exemplo.com, token_env: SC_MCP_ARGOCD_TOKEN,
               escopos: [web]}
```

Aprovação de escrita CI/CD, exemplo nível 4:
`{"ambiente":"laboratorio","template":"argocd-sync","alvo":"web","confirmacao":"argocd-sync:laboratorio/web","approved_by":"voce","expires":<unix>}`.

```yaml
mcp:
  groups:
    laboratorio: {mode: readwrite-approved}
    producao: {mode: readonly}
  # user: ubuntu              # usuário SSH do MCP (padrão: default_user)
  # jump_host: production-jump
  # timeout_s: 30
  # max_output_bytes: 32768
  # approval_ttl_s: 600       # validade máxima da aprovação (teto: 3600)
```

```bash
# Quem sobe o processo é o agente MCP; manualmente é só para conferir:
sc mcp --help
SCCONFIG=~/.sshControl/laboratorio/config.yaml SC_MCP_TASK=diag-1 sc mcp
```

### Auto-Atualização

```bash
# Atualizar (pode precisar de sudo se instalado em /usr/local/bin)
sc update
# ou
sudo sc update
```

O comando:
1. Verifica a última versão no GitHub
2. Compara com a versão atual
3. Solicita confirmação do usuário
4. Baixa o binário apropriado para seu OS/arquitetura
5. **Confere o checksum SHA-256** publicado na release (digest do asset na
   API do GitHub ou arquivo `checksums.txt`): sem checksum, ou com
   checksum divergente, a atualização é **recusada** e o binário atual não
   é tocado
6. Substitui o binário atual (com backup)
7. Confirma a atualização

**Nota**: Se o sshControl foi instalado em `/usr/local/bin`, você precisará usar `sudo sc update`. Se instalou em um diretório pessoal (como `~/.local/bin`), não precisa de sudo.

A checagem de atualização em background (o aviso de nova versão ao usar o
`sc`) pode ser desligada com `SC_NO_UPDATE_CHECK=1` ou com
`disable_update_check: true` na seção `config:` do `config.yaml`. Isso não
afeta o `sc update` explícito. O `sc mcp` nunca checa atualização.

## MCP (`sc mcp`) e Kubernetes

O `sc mcp` expõe o sshControl para agentes de IA via MCP (STDIO) com
ferramentas **fechadas**: o agente não recebe shell, chave, IP, usuário,
endereço de servidor nem token — só nomes públicos e saídas sanitizadas.
Toda chamada, permitida ou negada, entra na auditoria JSONL encadeada por
hash (`~/.sshControl/mcp-audit.log`, 0600) com origem, task, LLM,
ferramenta, alvo, decisão, exit code e duração; se a auditoria falhar, a
resposta é retida.

### Ferramentas Kubernetes

| Ferramenta | O que faz |
|---|---|
| `k8s_list_contexts` | Contextos visíveis pela política (só nomes: contexto, namespaces, modo) |
| `k8s_get` | Pods/services/events/deployments de um namespace permitido, JSON sanitizado e truncado |
| `k8s_logs` | Fim do log de um pod (máx. 1000 linhas), sanitizado e truncado |
| `k8s_describe` | Describe de recurso da allowlist, sanitizado e truncado |
| `k8s_approved_action` | `rollout-restart`/`scale` em deployment, só com aprovação fora do canal |

Não há ferramenta de secrets, configmaps, exec, port-forward, apply ou
delete. Recurso/namespace/nome/container são validados por
regex/allowlist, argumento desconhecido é negado e o `kubectl` roda sem
shell, com argumentos estruturados e kubeconfig dedicado.

### Segurança em três trancas

1. **Política por contexto/namespace** em `~/.sshControl/mcp-k8s.yaml`
   (exemplo em `k8s/mcp-k8s.example.yaml`): `readonly` ou
   `readwrite-approved`. Sem política = negado e invisível. Namespace
   `producao`/`production`/`prod` é sempre readonly, mesmo se o arquivo
   pedir escrita.
2. **RBAC readonly por namespace** (`k8s/rbac.yaml`): ServiceAccount com
   get/list/watch de pods, pods/log, services, events e deployments — sem
   secrets, sem exec, sem port-forward, sem verbo de escrita. É a
   fronteira real: bug na política esbarra no apiserver.
3. **Aprovação fora do canal** para escrita: o humano escreve
   `~/.sshControl/mcp-approval.json` (0600) com a ação exata e validade
   curta; a aprovação é consumida uma única vez e a escrita usa outra
   ServiceAccount, com kubeconfig separado (`k8s/approved-actions.yaml`,
   opcional). Sem esse kubeconfig, `k8s_approved_action` é sempre negado.

O token nunca é lido pelo processo: só o caminho do kubeconfig dedicado é
passado ao `kubectl`, e caminho/endereço/token não aparecem em resposta,
erro ou auditoria. Passo a passo de RBAC, token e política em
[`k8s/README.md`](k8s/README.md).

### Como o time revisa

Olhe primeiro, nesta ordem: `policy()`/`effectiveK8sMode()` e
`parseTarget()` em `cmd/mcp_k8s.go` (negação por padrão, produção
readonly, allowlist + regex), `consumeApproval()` (casamento exato, uso
único), os verbos de `k8s/rbac.yaml`/`k8s/approved-actions.yaml`
(qualquer verbo novo é decisão de segurança) e a sanitização de
logs/describe/erros. Os testes em `cmd/mcp_k8s_test.go` cobrem negações
sem chamar o kubectl, sanitização/truncamento, aprovação de uso único e a
cadeia de auditoria.

Limites honestos: a matriz RBAC foi provada em k3s **sem agent** (control
plane real, sem node: `can-i` e token real, pod `Pending`) em 2026-12-20;
Kind **não** foi provado neste ambiente (kernel sem bridge/nftables e sem
cgroup delegável), então pod rodando + logs reais se provam no Mac com
`bash k8s/testar-no-mac.sh`. A sanitização cobre padrões conhecidos (JWT,
Bearer, `chave=valor` sensível, URL com credencial, chave privada); log
que imprime segredo em formato livre continua risco do workload — por
isso o RBAC não lê secrets e toda saída é truncada. A auditoria pressupõe
um único processo escritor (o servidor `sc mcp`) e o `kubectl` no PATH do
operador.

## Desenvolvimento

### Build Local

```bash
# Compila para Linux e macOS
make build

# Executa sem compilar
go run .

# Build com versão customizada
VERSION=v1.1.0 make build
```

### Qualidade e segurança na CI

O workflow `CI` executa três checks em pushes para `main` e em Pull Requests: testes Go, `golangci-lint` e `govulncheck`. As ferramentas são gratuitas e não precisam de conta ou token externo.

- **Testes Go**: executa a suíte com o detector de condições de corrida (`-race`) e publica `coverage.out` no artefato `go-coverage`. Os testes de SFTP usam servidores locais e arquivos temporários; os testes da CLI verificam o usuário e a senha que chegam à autenticação SSH.
- **golangci-lint v2.15.0**: usa as regras de `.golangci.yml` (`errcheck`, `govet`, `ineffassign`, `staticcheck` e `unused`). Cada execução disponibiliza o relatório JSON completo no artefato `golangci-lint-report`. Os apontamentos existentes continuam visíveis; novas ocorrências nas linhas alteradas fazem o check falhar, comparando com a base do PR ou com o commit anterior ao push.
- **govulncheck v1.9.0**: consulta a base de vulnerabilidades do Go e falha quando encontra vulnerabilidades conhecidas alcançáveis pelo código. Também informa problemas em dependências que não parecem ser chamados pelo projeto.

O workflow **CodeQL** complementa esses checks com análise de segurança do código Go e dos workflows do GitHub Actions, usando as regras padrão. Ele executa nos PRs para `main`, em pushes para `main`, semanalmente e sob demanda pela aba Actions. Os resultados ficam em **Security → Code scanning**, separados por linguagem.

O badge CodeQL mostra o status da execução na `main`; uma execução bem-sucedida ainda pode gerar alertas que precisam ser analisados e tratados.

Para executar localmente, use Go 1.26 com o patch mais recente e instale `golangci-lint` v2.15.0 pelos [binários oficiais](https://golangci-lint.run/docs/welcome/install/local/):

```bash
go test -race -coverprofile=coverage.out ./...
go tool cover -func=coverage.out

# Auditoria completa: retorna erro enquanto houver apontamentos existentes
golangci-lint run

# Apenas novas ocorrências em relação à main
git fetch origin
golangci-lint run --new-from-rev=origin/main

go install golang.org/x/vuln/cmd/govulncheck@v1.9.0
govulncheck ./...
```

### Criar uma Release

```bash
# 1. Commite todas as mudanças
git add .
git commit -m "chore: Release v1.1.0"

# 2. Crie e envie a tag
git tag -a v1.1.0 -m "Release v1.1.0"
git push origin main
git push origin v1.1.0
```

O GitHub Actions automaticamente:
- Compila para todas as plataformas
- Cria arquivos tar.gz
- Gera checksums
- Publica a release

## Requisitos

- Go 1.26+ (para compilar; use o patch mais recente)
- Acesso SSH aos hosts desejados
- Git (para versionamento durante build)

## Licença

Este projeto é distribuído sob a licença GPL-3.0. Veja o arquivo [LICENSE](https://github.com/alexeiev/sshControl/blob/main/LICENSE) para mais detalhes.

## Contribuindo

Contribuições são bem-vindas! Por favor:
1. Fork o projeto
2. Crie uma branch para sua feature
3. Commit suas mudanças
4. Push para a branch
5. Abra um Pull Request

## Changelog

Veja o [CHANGELOG.md](CHANGELOG.md) para o histórico detalhado de mudanças em cada versão.

## Suporte

Para reportar bugs ou solicitar features, abra uma [issue](https://github.com/alexeiev/sshControl/issues).
