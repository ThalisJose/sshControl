package updater

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

const (
	githubAPIURL = "https://api.github.com/repos/%s/%s/releases/latest"
	repoOwner    = "alexeiev"
	repoName     = "sshControl"
	timeout      = 30 * time.Second
)

// Release representa uma release do GitHub
type Release struct {
	TagName    string  `json:"tag_name"`
	Name       string  `json:"name"`
	Body       string  `json:"body"`
	Draft      bool    `json:"draft"`
	Prerelease bool    `json:"prerelease"`
	Assets     []Asset `json:"assets"`
}

// Asset representa um arquivo anexado a uma release
type Asset struct {
	Name               string `json:"name"`
	BrowserDownloadURL string `json:"browser_download_url"`
	Size               int    `json:"size"`
	// Digest é o hash que a API do GitHub publica por asset
	// (ex.: "sha256:<hex>"), quando disponível.
	Digest string `json:"digest,omitempty"`
}

// Updater gerencia atualizações da ferramenta
type Updater struct {
	CurrentVersion string
	RepoOwner      string
	RepoName       string
}

// New cria um novo Updater
func New(currentVersion string) *Updater {
	return &Updater{
		CurrentVersion: currentVersion,
		RepoOwner:      repoOwner,
		RepoName:       repoName,
	}
}

// CheckForUpdates verifica se há uma nova versão disponível
func (u *Updater) CheckForUpdates() (*Release, bool, error) {
	url := fmt.Sprintf(githubAPIURL, u.RepoOwner, u.RepoName)

	client := &http.Client{Timeout: timeout}
	resp, err := client.Get(url)
	if err != nil {
		return nil, false, fmt.Errorf("erro ao consultar GitHub API: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, false, fmt.Errorf("GitHub API retornou status %d", resp.StatusCode)
	}

	var release Release
	if err := json.NewDecoder(resp.Body).Decode(&release); err != nil {
		return nil, false, fmt.Errorf("erro ao decodificar resposta: %w", err)
	}

	// Ignora draft e pre-releases
	if release.Draft || release.Prerelease {
		return nil, false, nil
	}

	// Compara versões
	hasUpdate := u.compareVersions(u.CurrentVersion, release.TagName)
	return &release, hasUpdate, nil
}

// Update baixa e instala a nova versão. O download só é aceito com o
// checksum SHA-256 conferido (digest do asset na API do GitHub ou arquivo
// checksums.txt da release): sem checksum, ou com checksum divergente, a
// atualização é recusada e o binário atual não é tocado.
func (u *Updater) Update(release *Release) error {
	assetName := u.getAssetName(release.TagName)

	fmt.Printf("Baixando %s...\n", assetName)
	tmpFile, err := u.downloadAndVerify(release, assetName, &http.Client{Timeout: 5 * time.Minute})
	if err != nil {
		return err
	}
	defer os.Remove(tmpFile.Name())
	defer tmpFile.Close()
	fmt.Println("✅ Checksum SHA-256 conferido.")

	if _, err := tmpFile.Seek(0, 0); err != nil {
		return fmt.Errorf("erro ao reposicionar arquivo: %w", err)
	}

	newBinaryPath, err := u.extractBinary(tmpFile)
	if err != nil {
		return fmt.Errorf("erro ao extrair binário: %w", err)
	}
	defer os.Remove(newBinaryPath)

	// Substitui o binário atual
	if err := u.replaceBinary(newBinaryPath); err != nil {
		return fmt.Errorf("erro ao substituir binário: %w", err)
	}

	fmt.Println("✅ Atualização concluída com sucesso!")
	fmt.Printf("Nova versão: %s\n", release.TagName)

	return nil
}

// downloadAndVerify baixa o asset para um arquivo temporário e confere o
// SHA-256 contra o checksum publicado na release. Sem checksum publicado
// (nem digest do asset, nem checksums.txt com o asset), recusa baixar.
func (u *Updater) downloadAndVerify(release *Release, assetName string, client *http.Client) (*os.File, error) {
	var asset *Asset
	for i := range release.Assets {
		if release.Assets[i].Name == assetName {
			asset = &release.Assets[i]
			break
		}
	}
	if asset == nil || asset.BrowserDownloadURL == "" {
		return nil, fmt.Errorf("asset não encontrado para %s/%s", runtime.GOOS, runtime.GOARCH)
	}

	expected, err := u.expectedChecksum(release, asset, client)
	if err != nil {
		return nil, err
	}
	if expected == "" {
		return nil, fmt.Errorf("release %s sem checksum SHA-256 para %s; atualização recusada por segurança", release.TagName, assetName)
	}

	resp, err := client.Get(asset.BrowserDownloadURL)
	if err != nil {
		return nil, fmt.Errorf("erro ao baixar: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("erro ao baixar: status %d", resp.StatusCode)
	}

	tmpFile, err := os.CreateTemp("", "sc-update-*.tar.gz")
	if err != nil {
		return nil, fmt.Errorf("erro ao criar arquivo temporário: %w", err)
	}
	hash := sha256.New()
	if _, err := io.Copy(io.MultiWriter(tmpFile, hash), resp.Body); err != nil {
		tmpFile.Close()
		os.Remove(tmpFile.Name())
		return nil, fmt.Errorf("erro ao salvar download: %w", err)
	}
	if got := hex.EncodeToString(hash.Sum(nil)); !strings.EqualFold(got, expected) {
		tmpFile.Close()
		os.Remove(tmpFile.Name())
		return nil, fmt.Errorf("checksum SHA-256 divergente para %s (esperado %s, obtido %s); atualização recusada", assetName, expected, got)
	}
	return tmpFile, nil
}

// expectedChecksum resolve o SHA-256 esperado do asset: primeiro o digest
// publicado pela API do GitHub, senão a linha do asset no checksums.txt da
// release. Retorna "" quando a release não publica checksum nenhum.
func (u *Updater) expectedChecksum(release *Release, asset *Asset, client *http.Client) (string, error) {
	if digest := strings.TrimSpace(asset.Digest); digest != "" {
		algo, value, found := strings.Cut(digest, ":")
		if found && strings.EqualFold(algo, "sha256") && isSHA256Hex(value) {
			return strings.ToLower(value), nil
		}
		return "", fmt.Errorf("digest publicado para %s não é um SHA-256 válido (%q); atualização recusada", asset.Name, digest)
	}

	var checksumsURL string
	for _, candidate := range release.Assets {
		if candidate.Name == "checksums.txt" {
			checksumsURL = candidate.BrowserDownloadURL
			break
		}
	}
	if checksumsURL == "" {
		return "", nil
	}
	resp, err := client.Get(checksumsURL)
	if err != nil {
		return "", fmt.Errorf("erro ao baixar checksums.txt: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("erro ao baixar checksums.txt: status %d", resp.StatusCode)
	}
	content, err := io.ReadAll(io.LimitReader(resp.Body, 1024*1024))
	if err != nil {
		return "", fmt.Errorf("erro ao ler checksums.txt: %w", err)
	}
	return parseChecksums(string(content), asset.Name), nil
}

// parseChecksums extrai o SHA-256 de um asset do formato do sha256sum:
// "<hash>  <nome>" ou "<hash> *<nome>", uma linha por arquivo.
func parseChecksums(content, assetName string) string {
	for _, line := range strings.Split(content, "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) != 2 || !isSHA256Hex(fields[0]) {
			continue
		}
		name := strings.TrimPrefix(fields[1], "*")
		name = filepath.Base(name)
		if name == assetName {
			return strings.ToLower(fields[0])
		}
	}
	return ""
}

func isSHA256Hex(value string) bool {
	if len(value) != 64 {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

// extractBinary extrai o binário do arquivo tar.gz
func (u *Updater) extractBinary(file *os.File) (string, error) {
	gzr, err := gzip.NewReader(file)
	if err != nil {
		return "", fmt.Errorf("erro ao descompactar gzip: %w", err)
	}
	defer gzr.Close()

	tr := tar.NewReader(gzr)

	for {
		header, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return "", fmt.Errorf("erro ao ler tar: %w", err)
		}

		// Procura pelo arquivo 'sc'
		if header.Name == "sc" && header.Typeflag == tar.TypeReg {
			tmpBinary, err := os.CreateTemp("", "sc-new-*")
			if err != nil {
				return "", fmt.Errorf("erro ao criar arquivo temporário: %w", err)
			}
			defer tmpBinary.Close()

			if _, err := io.Copy(tmpBinary, tr); err != nil {
				os.Remove(tmpBinary.Name())
				return "", fmt.Errorf("erro ao copiar binário: %w", err)
			}

			// Define permissões executáveis
			if err := os.Chmod(tmpBinary.Name(), 0755); err != nil {
				os.Remove(tmpBinary.Name())
				return "", fmt.Errorf("erro ao definir permissões: %w", err)
			}

			return tmpBinary.Name(), nil
		}
	}

	return "", fmt.Errorf("binário 'sc' não encontrado no arquivo")
}

// replaceBinary substitui o binário atual pelo novo
func (u *Updater) replaceBinary(newBinaryPath string) error {
	// Obtém o caminho do binário atual
	currentBinaryPath, err := os.Executable()
	if err != nil {
		return fmt.Errorf("erro ao obter caminho do executável: %w", err)
	}

	// Resolve symlinks
	currentBinaryPath, err = filepath.EvalSymlinks(currentBinaryPath)
	if err != nil {
		return fmt.Errorf("erro ao resolver symlinks: %w", err)
	}

	// Verifica se temos permissão de escrita no diretório
	dir := filepath.Dir(currentBinaryPath)
	if !hasWritePermission(dir) {
		return fmt.Errorf("permissão negada para atualizar %s\n\nPara atualizar, execute com sudo:\n  sudo sc update", currentBinaryPath)
	}

	// Cria backup do binário atual
	backupPath := currentBinaryPath + ".backup"
	if err := os.Rename(currentBinaryPath, backupPath); err != nil {
		// Verifica se é erro de permissão
		if os.IsPermission(err) {
			return fmt.Errorf("permissão negada para atualizar %s\n\nPara atualizar, execute com sudo:\n  sudo sc update", currentBinaryPath)
		}
		return fmt.Errorf("erro ao criar backup: %w", err)
	}

	// Copia o novo binário para o local do atual
	if err := copyFile(newBinaryPath, currentBinaryPath); err != nil {
		// Tenta restaurar backup em caso de erro
		os.Rename(backupPath, currentBinaryPath)
		return fmt.Errorf("erro ao copiar novo binário: %w", err)
	}

	// Define permissões executáveis
	if err := os.Chmod(currentBinaryPath, 0755); err != nil {
		return fmt.Errorf("erro ao definir permissões: %w", err)
	}

	// Remove backup se tudo correu bem
	os.Remove(backupPath)

	return nil
}

// hasWritePermission verifica se temos permissão de escrita no diretório
func hasWritePermission(dir string) bool {
	// Tenta criar um arquivo temporário no diretório
	testFile := filepath.Join(dir, ".sc-write-test")
	f, err := os.Create(testFile)
	if err != nil {
		return false
	}
	f.Close()
	os.Remove(testFile)
	return true
}

// copyFile copia um arquivo
func copyFile(src, dst string) error {
	sourceFile, err := os.Open(src)
	if err != nil {
		return err
	}
	defer sourceFile.Close()

	destFile, err := os.Create(dst)
	if err != nil {
		return err
	}
	defer destFile.Close()

	_, err = io.Copy(destFile, sourceFile)
	return err
}

// getAssetName retorna o nome do asset baseado no OS e arquitetura
func (u *Updater) getAssetName(version string) string {
	return fmt.Sprintf("sc-%s-%s-%s.tar.gz", version, runtime.GOOS, runtime.GOARCH)
}

// compareVersions compara duas versões e retorna true se newVersion > currentVersion
func (u *Updater) compareVersions(current, latest string) bool {
	// Remove 'v' prefix se presente
	current = strings.TrimPrefix(current, "v")
	latest = strings.TrimPrefix(latest, "v")

	// Trata versão "dev" como antiga
	if current == "dev" {
		return true
	}

	currentCore, currentSuffix := splitVersionCore(current)
	latestCore, latestSuffix := splitVersionCore(latest)

	currentParts, currentOK := parseVersionParts(currentCore)
	latestParts, latestOK := parseVersionParts(latestCore)
	if currentOK && latestOK {
		if cmp := compareVersionParts(currentParts, latestParts); cmp != 0 {
			return cmp < 0
		}
		if currentSuffix != "" && latestSuffix == "" {
			return true
		}
		if currentSuffix == "" && latestSuffix != "" {
			return false
		}
		if currentSuffix != "" && latestSuffix != "" {
			return latestSuffix > currentSuffix
		}
	}

	return latest > current
}

func splitVersionCore(version string) (string, string) {
	for i, char := range version {
		if char == '-' || char == '+' {
			return version[:i], version[i+1:]
		}
	}
	return version, ""
}

func parseVersionParts(version string) ([]int, bool) {
	if version == "" {
		return nil, false
	}

	parts := strings.Split(version, ".")
	parsed := make([]int, 0, len(parts))
	for _, part := range parts {
		if part == "" {
			return nil, false
		}
		value, err := strconv.Atoi(part)
		if err != nil {
			return nil, false
		}
		parsed = append(parsed, value)
	}

	return parsed, true
}

func compareVersionParts(currentParts, latestParts []int) int {
	maxLen := int(math.Max(float64(len(currentParts)), float64(len(latestParts))))
	for i := 0; i < maxLen; i++ {
		currentPart := 0
		latestPart := 0
		if i < len(currentParts) {
			currentPart = currentParts[i]
		}
		if i < len(latestParts) {
			latestPart = latestParts[i]
		}
		if currentPart != latestPart {
			if currentPart < latestPart {
				return -1
			}
			return 1
		}
	}
	return 0
}
