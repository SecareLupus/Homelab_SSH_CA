package web

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/SecareLupus/Fenrir_Homelab_SSH_CA/internal/auth"
	"golang.org/x/crypto/ssh"
)

// setupServerWithAPIKey creates a test server with an admin user that has a known API key.
// Returns the server and the raw API key string for use in X-API-Key headers.
func setupServerWithAPIKey(t *testing.T) (*Server, string) {
	s := setupServer(t)

	uid, err := s.db.GetUserID("admin")
	if err != nil {
		t.Fatalf("get admin user id: %v", err)
	}

	rawKey := "test-api-key-0123456789abcdef"
	hash := auth.HashAPIKey(rawKey, s.systemSalt)
	if err := s.db.CreateAPIKey(uid, hash, "Test Key"); err != nil {
		t.Fatalf("create api key: %v", err)
	}

	return s, rawKey
}

func TestAPISignIntermediate_Unauthenticated(t *testing.T) {
	s := setupServer(t)

	body := `{"pubkey":"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIABC","type":"user"}`
	req := httptest.NewRequest("POST", "/api/v1/ca/sign-intermediate", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	s.mux.ServeHTTP(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Errorf("expected 401, got %d: %s", w.Code, w.Body.String())
	}
}

func TestAPISignIntermediate_GET(t *testing.T) {
	s := setupServer(t)

	req := httptest.NewRequest("GET", "/api/v1/ca/sign-intermediate", nil)
	w := httptest.NewRecorder()

	s.mux.ServeHTTP(w, req)

	if w.Code != http.StatusMethodNotAllowed {
		t.Errorf("expected 405, got %d", w.Code)
	}
}

func TestAPISignIntermediate_InvalidJSON(t *testing.T) {
	s, apiKey := setupServerWithAPIKey(t)

	req := httptest.NewRequest("POST", "/api/v1/ca/sign-intermediate", strings.NewReader("not json"))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-API-Key", apiKey)
	w := httptest.NewRecorder()

	s.mux.ServeHTTP(w, req)

	if w.Code != http.StatusBadRequest {
		t.Errorf("expected 400, got %d: %s", w.Code, w.Body.String())
	}
}

func TestAPISignIntermediate_InvalidPubkey(t *testing.T) {
	s, apiKey := setupServerWithAPIKey(t)

	body := `{"pubkey":"not-a-valid-ssh-key","type":"user"}`
	req := httptest.NewRequest("POST", "/api/v1/ca/sign-intermediate", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-API-Key", apiKey)
	w := httptest.NewRecorder()

	s.mux.ServeHTTP(w, req)

	if w.Code != http.StatusBadRequest {
		t.Errorf("expected 400, got %d: %s", w.Code, w.Body.String())
	}
}

func TestAPISignIntermediate_InvalidType(t *testing.T) {
	s, apiKey := setupServerWithAPIKey(t)

	// Generate a valid test key
	testKey, _, err := generateTestKeyPair()
	if err != nil {
		t.Fatalf("generate test key: %v", err)
	}

	body, _ := json.Marshal(map[string]string{
		"pubkey": string(ssh.MarshalAuthorizedKey(testKey)),
		"type":   "invalid",
	})
	req := httptest.NewRequest("POST", "/api/v1/ca/sign-intermediate", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-API-Key", apiKey)
	w := httptest.NewRecorder()

	s.mux.ServeHTTP(w, req)

	if w.Code != http.StatusBadRequest {
		t.Errorf("expected 400, got %d: %s", w.Code, w.Body.String())
	}
}

func TestAPISignIntermediate_UserCert(t *testing.T) {
	s, apiKey := setupServerWithAPIKey(t)

	testKey, _, err := generateTestKeyPair()
	if err != nil {
		t.Fatalf("generate test key: %v", err)
	}

	pubKeyStr := string(ssh.MarshalAuthorizedKey(testKey))
	body, _ := json.Marshal(map[string]any{
		"pubkey": pubKeyStr,
		"type":   "user",
		"ttl":    3600,
	})
	req := httptest.NewRequest("POST", "/api/v1/ca/sign-intermediate", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-API-Key", apiKey)
	w := httptest.NewRecorder()

	s.mux.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	// Verify the response is a valid SSH certificate
	certBody := w.Body.String()
	pubKey, _, _, _, err := ssh.ParseAuthorizedKey([]byte(certBody))
	if err != nil {
		t.Fatalf("response is not a valid SSH authorized key: %v", err)
	}

	cert, ok := pubKey.(*ssh.Certificate)
	if !ok {
		t.Fatalf("response is not an SSH certificate, got type: %T", pubKey)
	}

	if cert.CertType != ssh.UserCert {
		t.Errorf("expected user cert, got type %d", cert.CertType)
	}
	if cert.KeyId != "intermediate-user-ca" {
		t.Errorf("expected KeyId 'intermediate-user-ca', got %q", cert.KeyId)
	}
	if cert.ValidBefore <= cert.ValidAfter {
		t.Error("certificate validity period is not positive")
	}
	if cert.ValidBefore-cert.ValidAfter > 3601 { // allow 1s clock skew
		t.Errorf("expected TTL ~3600, got %d", cert.ValidBefore-cert.ValidAfter)
	}
}

func TestAPISignIntermediate_HostCert(t *testing.T) {
	s, apiKey := setupServerWithAPIKey(t)

	testKey, _, err := generateTestKeyPair()
	if err != nil {
		t.Fatalf("generate test key: %v", err)
	}

	pubKeyStr := string(ssh.MarshalAuthorizedKey(testKey))
	body, _ := json.Marshal(map[string]any{
		"pubkey": pubKeyStr,
		"type":   "host",
	})
	req := httptest.NewRequest("POST", "/api/v1/ca/sign-intermediate", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-API-Key", apiKey)
	w := httptest.NewRecorder()

	s.mux.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	pubKey, _, _, _, err := ssh.ParseAuthorizedKey([]byte(w.Body.String()))
	if err != nil {
		t.Fatalf("response is not a valid SSH authorized key: %v", err)
	}

	cert, ok := pubKey.(*ssh.Certificate)
	if !ok {
		t.Fatalf("response is not an SSH certificate, got type: %T", pubKey)
	}

	if cert.CertType != ssh.HostCert {
		t.Errorf("expected host cert, got type %d", cert.CertType)
	}
	if cert.KeyId != "intermediate-host-ca" {
		t.Errorf("expected KeyId 'intermediate-host-ca', got %q", cert.KeyId)
	}
}

func TestAPISignIntermediate_DefaultTTL(t *testing.T) {
	s, apiKey := setupServerWithAPIKey(t)

	testKey, _, err := generateTestKeyPair()
	if err != nil {
		t.Fatalf("generate test key: %v", err)
	}

	pubKeyStr := string(ssh.MarshalAuthorizedKey(testKey))
	body, _ := json.Marshal(map[string]string{
		"pubkey": pubKeyStr,
		"type":   "user",
	})
	req := httptest.NewRequest("POST", "/api/v1/ca/sign-intermediate", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-API-Key", apiKey)
	w := httptest.NewRecorder()

	s.mux.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	pubKey, _, _, _, _ := ssh.ParseAuthorizedKey([]byte(w.Body.String()))
	cert := pubKey.(*ssh.Certificate)

	// Default TTL is 31536000 (1 year), allow small variance
	if cert.ValidBefore-cert.ValidAfter < 31535900 || cert.ValidBefore-cert.ValidAfter > 31536100 {
		t.Errorf("expected default TTL ~31536000, got %d", cert.ValidBefore-cert.ValidAfter)
	}
}

// generateTestKeyPair creates an ephemeral ed25519 keypair for testing.
func generateTestKeyPair() (ssh.PublicKey, ssh.Signer, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	signer, err := ssh.NewSignerFromSigner(priv)
	if err != nil {
		return nil, nil, err
	}
	return signer.PublicKey(), signer, nil
}
