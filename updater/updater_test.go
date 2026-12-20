package updater

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func TestCompareVersions(t *testing.T) {
	t.Parallel()

	u := New("dev")

	tests := []struct {
		name    string
		current string
		latest  string
		want    bool
	}{
		{name: "dev is always older", current: "dev", latest: "v1.0.0", want: true},
		{name: "higher patch version", current: "v1.2.3", latest: "v1.2.4", want: true},
		{name: "higher minor version", current: "v1.2.9", latest: "v1.10.0", want: true},
		{name: "same version", current: "v1.2.3", latest: "v1.2.3", want: false},
		{name: "older latest version", current: "v2.0.0", latest: "v1.9.9", want: false},
		{name: "fallback lexical when non numeric", current: "v1.2.3-beta", latest: "v1.2.3", want: true},
	}

	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			if got := u.compareVersions(tt.current, tt.latest); got != tt.want {
				t.Fatalf("compareVersions(%q, %q) = %v, want %v", tt.current, tt.latest, got, tt.want)
			}
		})
	}
}

func TestParseVersionParts(t *testing.T) {
	t.Parallel()

	got, ok := parseVersionParts("1.10.3")
	if !ok {
		t.Fatal("parseVersionParts returned ok=false for valid semver")
	}

	want := []int{1, 10, 3}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("parseVersionParts = %v, want %v", got, want)
		}
	}

	if _, ok := parseVersionParts("1.2.beta"); ok {
		t.Fatal("parseVersionParts should reject non-numeric parts")
	}
}

func TestParseChecksums(t *testing.T) {
	t.Parallel()
	hash := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	content := hash + "  sc-v1.0.0-linux-amd64.tar.gz\n" +
		"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa *sc-v1.0.0-darwin-arm64.tar.gz\n" +
		"linha invalida\n"
	if got := parseChecksums(content, "sc-v1.0.0-linux-amd64.tar.gz"); got != hash {
		t.Fatalf("parseChecksums = %q, want %q", got, hash)
	}
	if got := parseChecksums(content, "sc-v1.0.0-darwin-arm64.tar.gz"); got != strings.Repeat("a", 64) {
		t.Fatalf("parseChecksums com * = %q", got)
	}
	if got := parseChecksums(content, "outro.tar.gz"); got != "" {
		t.Fatalf("asset ausente deveria retornar vazio, obteve %q", got)
	}
}

func TestDownloadAndVerifyChecksum(t *testing.T) {
	t.Parallel()
	conteudo := []byte("binario-falso")
	sum := sha256.Sum256(conteudo)
	hashCerto := hex.EncodeToString(sum[:])
	assetName := "sc-v9.9.9-linux-amd64.tar.gz"

	servidor := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/" + assetName:
			w.Write(conteudo)
		case "/checksums.txt":
			fmt.Fprintf(w, "%s  %s\n", hashCerto, assetName)
		default:
			http.NotFound(w, r)
		}
	}))
	defer servidor.Close()
	client := servidor.Client()

	releaseComChecksums := &Release{TagName: "v9.9.9", Assets: []Asset{
		{Name: assetName, BrowserDownloadURL: servidor.URL + "/" + assetName},
		{Name: "checksums.txt", BrowserDownloadURL: servidor.URL + "/checksums.txt"},
	}}
	u := New("v1.0.0")
	tmpFile, err := u.downloadAndVerify(releaseComChecksums, assetName, client)
	if err != nil {
		t.Fatalf("checksum certo deveria aceitar: %v", err)
	}
	tmpFile.Close()
	os.Remove(tmpFile.Name())

	// Sem checksum publicado: recusa antes de baixar o binário.
	semChecksum := &Release{TagName: "v9.9.9", Assets: []Asset{
		{Name: assetName, BrowserDownloadURL: servidor.URL + "/" + assetName},
	}}
	if _, err := u.downloadAndVerify(semChecksum, assetName, client); err == nil ||
		!strings.Contains(err.Error(), "sem checksum") {
		t.Fatalf("sem checksum deveria recusar: %v", err)
	}

	// Digest divergente: recusa.
	digestErrado := &Release{TagName: "v9.9.9", Assets: []Asset{
		{Name: assetName, BrowserDownloadURL: servidor.URL + "/" + assetName,
			Digest: "sha256:" + strings.Repeat("0", 64)},
	}}
	if _, err := u.downloadAndVerify(digestErrado, assetName, client); err == nil ||
		!strings.Contains(err.Error(), "divergente") {
		t.Fatalf("checksum divergente deveria recusar: %v", err)
	}

	// Digest certo da API: aceita sem checksums.txt.
	digestCerto := &Release{TagName: "v9.9.9", Assets: []Asset{
		{Name: assetName, BrowserDownloadURL: servidor.URL + "/" + assetName,
			Digest: "sha256:" + hashCerto},
	}}
	tmpFile, err = u.downloadAndVerify(digestCerto, assetName, client)
	if err != nil {
		t.Fatalf("digest certo deveria aceitar: %v", err)
	}
	tmpFile.Close()
	os.Remove(tmpFile.Name())
}
