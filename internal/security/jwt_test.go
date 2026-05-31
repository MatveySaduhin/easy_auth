package security

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func TestJWTManagerIssueAccessTokenUsesEdDSAAndKid(t *testing.T) {
	manager := newTestJWTManager(t, 15*time.Minute)

	tokenString, _, err := manager.IssueAccessToken("user-1", "session-1")
	if err != nil {
		t.Fatalf("IssueAccessToken() error = %v", err)
	}

	header := parseJWTHeader(t, tokenString)
	if header["alg"] != "EdDSA" {
		t.Fatalf("alg = %v, want EdDSA", header["alg"])
	}

	if header["typ"] != "JWT" {
		t.Fatalf("typ = %v, want JWT", header["typ"])
	}

	if header["kid"] != "test-key" {
		t.Fatalf("kid = %v, want test-key", header["kid"])
	}
}

func TestJWTManagerParseAccessTokenValid(t *testing.T) {
	manager := newTestJWTManager(t, 15*time.Minute)

	token, _, err := manager.IssueAccessToken("user-1", "session-1")
	if err != nil {
		t.Fatalf("IssueAccessToken() error = %v", err)
	}

	claims, err := manager.ParseAccessToken(token)
	if err != nil {
		t.Fatalf("ParseAccessToken() error = %v", err)
	}

	if claims.Subject != "user-1" {
		t.Fatalf("ParseAccessToken() subject = %q, want %q", claims.Subject, "user-1")
	}

	if claims.SessionID != "session-1" {
		t.Fatalf("ParseAccessToken() session ID = %q, want %q", claims.SessionID, "session-1")
	}
}

func TestJWTManagerParseAccessTokenWrongKey(t *testing.T) {
	issuer := newTestJWTManager(t, 15*time.Minute)
	validator := newTestJWTManager(t, 15*time.Minute)

	token, _, err := issuer.IssueAccessToken("user-1", "session-1")
	if err != nil {
		t.Fatalf("IssueAccessToken() error = %v", err)
	}

	_, err = validator.ParseAccessToken(token)
	if !errors.Is(err, ErrInvalidAccessToken) {
		t.Fatalf("ParseAccessToken() error = %v, want %v", err, ErrInvalidAccessToken)
	}
}

func TestJWTManagerParseAccessTokenWrongAlgorithm(t *testing.T) {
	manager := newTestJWTManager(t, 15*time.Minute)

	token := jwt.NewWithClaims(jwt.SigningMethodHS256, AccessClaims{
		SessionID: "session-1",
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    "easy-auth",
			Subject:   "user-1",
			Audience:  jwt.ClaimStrings{"easy-auth-api"},
			ExpiresAt: jwt.NewNumericDate(time.Now().UTC().Add(time.Minute)),
		},
	})
	token.Header["kid"] = "test-key"
	tokenString, err := token.SignedString([]byte("test-secret-at-least-32-characters"))
	if err != nil {
		t.Fatalf("sign HS256 token: %v", err)
	}

	_, err = manager.ParseAccessToken(tokenString)
	if !errors.Is(err, ErrInvalidAccessToken) {
		t.Fatalf("ParseAccessToken() error = %v, want %v", err, ErrInvalidAccessToken)
	}
}

func TestJWTManagerParseAccessTokenMissingKid(t *testing.T) {
	manager := newTestJWTManager(t, 15*time.Minute)
	tokenString := signAccessToken(t, manager.privateKey, "", "user-1", "session-1", time.Now().UTC().Add(time.Minute))

	_, err := manager.ParseAccessToken(tokenString)
	if !errors.Is(err, ErrInvalidAccessToken) {
		t.Fatalf("ParseAccessToken() error = %v, want %v", err, ErrInvalidAccessToken)
	}
}

func TestJWTManagerParseAccessTokenWrongKid(t *testing.T) {
	manager := newTestJWTManager(t, 15*time.Minute)
	tokenString := signAccessToken(t, manager.privateKey, "wrong-key", "user-1", "session-1", time.Now().UTC().Add(time.Minute))

	_, err := manager.ParseAccessToken(tokenString)
	if !errors.Is(err, ErrInvalidAccessToken) {
		t.Fatalf("ParseAccessToken() error = %v, want %v", err, ErrInvalidAccessToken)
	}
}

func TestJWTManagerParseAccessTokenMissingSubject(t *testing.T) {
	manager := newTestJWTManager(t, 15*time.Minute)
	tokenString := signAccessToken(t, manager.privateKey, "test-key", "", "session-1", time.Now().UTC().Add(time.Minute))

	_, err := manager.ParseAccessToken(tokenString)
	if !errors.Is(err, ErrInvalidAccessToken) {
		t.Fatalf("ParseAccessToken() error = %v, want %v", err, ErrInvalidAccessToken)
	}
}

func TestJWTManagerParseAccessTokenMissingSessionID(t *testing.T) {
	manager := newTestJWTManager(t, 15*time.Minute)
	tokenString := signAccessToken(t, manager.privateKey, "test-key", "user-1", "", time.Now().UTC().Add(time.Minute))

	_, err := manager.ParseAccessToken(tokenString)
	if !errors.Is(err, ErrInvalidAccessToken) {
		t.Fatalf("ParseAccessToken() error = %v, want %v", err, ErrInvalidAccessToken)
	}
}

func TestJWTManagerParseAccessTokenExpired(t *testing.T) {
	manager := newTestJWTManager(t, -time.Minute)

	token, _, err := manager.IssueAccessToken("user-1", "session-1")
	if err != nil {
		t.Fatalf("IssueAccessToken() error = %v", err)
	}

	_, err = manager.ParseAccessToken(token)
	if !errors.Is(err, ErrInvalidAccessToken) {
		t.Fatalf("ParseAccessToken() error = %v, want %v", err, ErrInvalidAccessToken)
	}
}

func TestJWTManagerPublicJWKS(t *testing.T) {
	manager := newTestJWTManager(t, 15*time.Minute)

	jwks := manager.PublicJWKS()
	if len(jwks.Keys) != 1 {
		t.Fatalf("JWKS keys len = %d, want %d", len(jwks.Keys), 1)
	}

	key := jwks.Keys[0]
	if key.KeyType != "OKP" || key.Curve != "Ed25519" || key.KeyID != "test-key" || key.Use != "sig" || key.Alg != "EdDSA" {
		t.Fatalf("JWK = %#v, want Ed25519 signing public key metadata", key)
	}

	wantX := base64.RawURLEncoding.EncodeToString(manager.publicKey)
	if key.X != wantX {
		t.Fatalf("JWK x = %q, want %q", key.X, wantX)
	}

	encoded, err := json.Marshal(jwks)
	if err != nil {
		t.Fatalf("marshal JWKS: %v", err)
	}
	body := string(encoded)
	if strings.Contains(body, "PRIVATE KEY") || strings.Contains(body, base64.RawURLEncoding.EncodeToString(manager.privateKey)) {
		t.Fatalf("JWKS exposes private key material: %s", body)
	}
}

func TestLoadOrGenerateEd25519KeyPairEphemeral(t *testing.T) {
	keyPair, err := LoadOrGenerateEd25519KeyPair("", "")
	if err != nil {
		t.Fatalf("LoadOrGenerateEd25519KeyPair() error = %v", err)
	}

	if !keyPair.Ephemeral {
		t.Fatal("Ephemeral = false, want true")
	}

	if err := validateEd25519KeyPair(keyPair.PrivateKey, keyPair.PublicKey); err != nil {
		t.Fatalf("generated key pair invalid: %v", err)
	}
}

func TestLoadOrGenerateEd25519KeyPairFromPEMFiles(t *testing.T) {
	privateKey, publicKey := generateTestKeys(t)
	privateKeyFile, publicKeyFile := writeKeyPairPEM(t, privateKey, publicKey)

	keyPair, err := LoadOrGenerateEd25519KeyPair(privateKeyFile, publicKeyFile)
	if err != nil {
		t.Fatalf("LoadOrGenerateEd25519KeyPair() error = %v", err)
	}

	if keyPair.Ephemeral {
		t.Fatal("Ephemeral = true, want false")
	}

	if !bytes.Equal(publicKey, keyPair.PublicKey) {
		t.Fatalf("loaded public key does not match original")
	}
}

func TestLoadOrGenerateEd25519KeyPairRejectsMismatchedPEMFiles(t *testing.T) {
	privateKey, _ := generateTestKeys(t)
	_, publicKey := generateTestKeys(t)
	privateKeyFile, publicKeyFile := writeKeyPairPEM(t, privateKey, publicKey)

	_, err := LoadOrGenerateEd25519KeyPair(privateKeyFile, publicKeyFile)
	if err == nil {
		t.Fatal("LoadOrGenerateEd25519KeyPair() error = nil, want error")
	}

	if !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("LoadOrGenerateEd25519KeyPair() error = %q, want mismatch error", err.Error())
	}
}

func TestLoadEd25519PrivateKeyRejectsNonEd25519Key(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}

	keyBytes, err := x509.MarshalPKCS8PrivateKey(rsaKey)
	if err != nil {
		t.Fatalf("marshal RSA key: %v", err)
	}

	path := filepath.Join(t.TempDir(), "private.pem")
	writePEMFile(t, path, "PRIVATE KEY", keyBytes)

	_, err = LoadEd25519PrivateKeyFromPEMFile(path)
	if err == nil {
		t.Fatal("LoadEd25519PrivateKeyFromPEMFile() error = nil, want error")
	}

	if !strings.Contains(err.Error(), "must be Ed25519") {
		t.Fatalf("LoadEd25519PrivateKeyFromPEMFile() error = %q, want Ed25519 error", err.Error())
	}
}

func TestNewJWTManagerRejectsEmptyKeyID(t *testing.T) {
	privateKey, publicKey := generateTestKeys(t)

	_, err := NewJWTManager(privateKey, publicKey, "", "easy-auth", "easy-auth-api", time.Minute)
	if err == nil {
		t.Fatal("NewJWTManager() error = nil, want error")
	}

	if !strings.Contains(err.Error(), "JWT_KEY_ID must not be empty") {
		t.Fatalf("NewJWTManager() error = %q, want empty key ID error", err.Error())
	}
}

func newTestJWTManager(t *testing.T, accessTTL time.Duration) *JWTManager {
	t.Helper()

	privateKey, publicKey := generateTestKeys(t)
	manager, err := NewJWTManager(privateKey, publicKey, "test-key", "easy-auth", "easy-auth-api", accessTTL)
	if err != nil {
		t.Fatalf("NewJWTManager() error = %v", err)
	}

	return manager
}

func generateTestKeys(t *testing.T) (ed25519.PrivateKey, ed25519.PublicKey) {
	t.Helper()

	privateKey, publicKey, err := GenerateEphemeralEd25519KeyPair()
	if err != nil {
		t.Fatalf("GenerateEphemeralEd25519KeyPair() error = %v", err)
	}

	return privateKey, publicKey
}

func signAccessToken(t *testing.T, privateKey ed25519.PrivateKey, keyID string, subject string, sessionID string, expiresAt time.Time) string {
	t.Helper()

	token := jwt.NewWithClaims(jwt.SigningMethodEdDSA, AccessClaims{
		SessionID: sessionID,
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    "easy-auth",
			Subject:   subject,
			Audience:  jwt.ClaimStrings{"easy-auth-api"},
			IssuedAt:  jwt.NewNumericDate(time.Now().UTC()),
			NotBefore: jwt.NewNumericDate(time.Now().UTC()),
			ExpiresAt: jwt.NewNumericDate(expiresAt),
		},
	})
	if keyID != "" {
		token.Header["kid"] = keyID
	}

	tokenString, err := token.SignedString(privateKey)
	if err != nil {
		t.Fatalf("sign token: %v", err)
	}

	return tokenString
}

func parseJWTHeader(t *testing.T, tokenString string) map[string]any {
	t.Helper()

	parts := strings.Split(tokenString, ".")
	if len(parts) != 3 {
		t.Fatalf("JWT parts len = %d, want 3", len(parts))
	}

	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		t.Fatalf("decode JWT header: %v", err)
	}

	var header map[string]any
	if err := json.Unmarshal(headerBytes, &header); err != nil {
		t.Fatalf("unmarshal JWT header: %v", err)
	}

	return header
}

func writeKeyPairPEM(t *testing.T, privateKey ed25519.PrivateKey, publicKey ed25519.PublicKey) (string, string) {
	t.Helper()

	dir := t.TempDir()

	privateKeyBytes, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		t.Fatalf("marshal private key: %v", err)
	}

	publicKeyBytes, err := x509.MarshalPKIXPublicKey(publicKey)
	if err != nil {
		t.Fatalf("marshal public key: %v", err)
	}

	privateKeyFile := filepath.Join(dir, "private.pem")
	publicKeyFile := filepath.Join(dir, "public.pem")
	writePEMFile(t, privateKeyFile, "PRIVATE KEY", privateKeyBytes)
	writePEMFile(t, publicKeyFile, "PUBLIC KEY", publicKeyBytes)

	return privateKeyFile, publicKeyFile
}

func writePEMFile(t *testing.T, path string, blockType string, derBytes []byte) {
	t.Helper()

	file, err := os.Create(path)
	if err != nil {
		t.Fatalf("create PEM file: %v", err)
	}
	defer file.Close()

	if err := pem.Encode(file, &pem.Block{Type: blockType, Bytes: derBytes}); err != nil {
		t.Fatalf("encode PEM file: %v", err)
	}
}
