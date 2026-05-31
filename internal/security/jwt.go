package security

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

var ErrInvalidAccessToken = errors.New("invalid access token")

type JWTManager struct {
	privateKey ed25519.PrivateKey
	publicKey  ed25519.PublicKey
	keyID      string
	issuer     string
	audience   string
	accessTTL  time.Duration
}

type AccessClaims struct {
	SessionID string `json:"sid"`
	jwt.RegisteredClaims
}

type JWKS struct {
	Keys []JWK `json:"keys"`
}

type JWK struct {
	KeyType string `json:"kty"`
	Curve   string `json:"crv"`
	KeyID   string `json:"kid"`
	Use     string `json:"use"`
	Alg     string `json:"alg"`
	X       string `json:"x"`
}

type Ed25519KeyPair struct {
	PrivateKey ed25519.PrivateKey
	PublicKey  ed25519.PublicKey
	Ephemeral  bool
}

func NewJWTManager(
	privateKey ed25519.PrivateKey,
	publicKey ed25519.PublicKey,
	keyID string,
	issuer string,
	audience string,
	accessTTL time.Duration,
) (*JWTManager, error) {
	if keyID == "" {
		return nil, fmt.Errorf("JWT_KEY_ID must not be empty")
	}

	if err := validateEd25519KeyPair(privateKey, publicKey); err != nil {
		return nil, err
	}

	return &JWTManager{
		privateKey: privateKey,
		publicKey:  publicKey,
		keyID:      keyID,
		issuer:     issuer,
		audience:   audience,
		accessTTL:  accessTTL,
	}, nil
}

func LoadOrGenerateEd25519KeyPair(privateKeyFile string, publicKeyFile string) (Ed25519KeyPair, error) {
	if privateKeyFile == "" && publicKeyFile == "" {
		privateKey, publicKey, err := GenerateEphemeralEd25519KeyPair()
		if err != nil {
			return Ed25519KeyPair{}, err
		}

		return Ed25519KeyPair{
			PrivateKey: privateKey,
			PublicKey:  publicKey,
			Ephemeral:  true,
		}, nil
	}

	privateKey, err := LoadEd25519PrivateKeyFromPEMFile(privateKeyFile)
	if err != nil {
		return Ed25519KeyPair{}, err
	}

	publicKey, err := LoadEd25519PublicKeyFromPEMFile(publicKeyFile)
	if err != nil {
		return Ed25519KeyPair{}, err
	}

	if err := validateEd25519KeyPair(privateKey, publicKey); err != nil {
		return Ed25519KeyPair{}, err
	}

	return Ed25519KeyPair{
		PrivateKey: privateKey,
		PublicKey:  publicKey,
	}, nil
}

func GenerateEphemeralEd25519KeyPair() (ed25519.PrivateKey, ed25519.PublicKey, error) {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("generate ed25519 key pair: %w", err)
	}

	return privateKey, publicKey, nil
}

func LoadEd25519PrivateKeyFromPEMFile(path string) (ed25519.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read JWT private key file: %w", err)
	}

	block, _ := pem.Decode(data)
	if block == nil || block.Type != "PRIVATE KEY" {
		return nil, fmt.Errorf("JWT private key file must contain a PKCS#8 PRIVATE KEY PEM block")
	}

	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse JWT private key: %w", err)
	}

	privateKey, ok := key.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("JWT private key must be Ed25519")
	}

	return privateKey, nil
}

func LoadEd25519PublicKeyFromPEMFile(path string) (ed25519.PublicKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read JWT public key file: %w", err)
	}

	block, _ := pem.Decode(data)
	if block == nil || block.Type != "PUBLIC KEY" {
		return nil, fmt.Errorf("JWT public key file must contain a PKIX PUBLIC KEY PEM block")
	}

	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse JWT public key: %w", err)
	}

	publicKey, ok := key.(ed25519.PublicKey)
	if !ok {
		return nil, fmt.Errorf("JWT public key must be Ed25519")
	}

	return publicKey, nil
}

func (m *JWTManager) IssueAccessToken(
	userID string,
	sessionID string,
) (string, time.Time, error) {
	now := time.Now().UTC()
	expiresAt := now.Add(m.accessTTL)

	claims := AccessClaims{
		SessionID: sessionID,
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    m.issuer,
			Subject:   userID,
			Audience:  jwt.ClaimStrings{m.audience},
			IssuedAt:  jwt.NewNumericDate(now),
			NotBefore: jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(expiresAt),
		},
	}

	token := jwt.NewWithClaims(jwt.SigningMethodEdDSA, claims)
	token.Header["kid"] = m.keyID

	signedToken, err := token.SignedString(m.privateKey)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("sign access token: %w", err)
	}

	return signedToken, expiresAt, nil
}

func (m *JWTManager) ParseAccessToken(tokenString string) (AccessClaims, error) {
	var claims AccessClaims

	token, err := jwt.ParseWithClaims(
		tokenString,
		&claims,
		func(token *jwt.Token) (any, error) {
			kid, ok := token.Header["kid"].(string)
			if !ok || kid == "" {
				return nil, ErrInvalidAccessToken
			}

			if kid != m.keyID {
				return nil, ErrInvalidAccessToken
			}

			return m.publicKey, nil
		},
		jwt.WithValidMethods([]string{jwt.SigningMethodEdDSA.Alg()}),
		jwt.WithIssuer(m.issuer),
		jwt.WithAudience(m.audience),
		jwt.WithExpirationRequired(),
	)
	if err != nil {
		return AccessClaims{}, fmt.Errorf("%w: %w", ErrInvalidAccessToken, err)
	}

	if !token.Valid || claims.Subject == "" || claims.SessionID == "" {
		return AccessClaims{}, ErrInvalidAccessToken
	}

	return claims, nil
}

func (m *JWTManager) PublicJWKS() JWKS {
	return JWKS{
		Keys: []JWK{
			{
				KeyType: "OKP",
				Curve:   "Ed25519",
				KeyID:   m.keyID,
				Use:     "sig",
				Alg:     jwt.SigningMethodEdDSA.Alg(),
				X:       base64.RawURLEncoding.EncodeToString(m.publicKey),
			},
		},
	}
}

func (m *JWTManager) GenerateRefreshToken() (string, string, error) {
	return GenerateRefreshToken()
}

func (m *JWTManager) HashRefreshToken(token string) string {
	return HashRefreshToken(token)
}

func validateEd25519KeyPair(privateKey ed25519.PrivateKey, publicKey ed25519.PublicKey) error {
	if len(privateKey) != ed25519.PrivateKeySize {
		return fmt.Errorf("JWT private key must be Ed25519")
	}

	if len(publicKey) != ed25519.PublicKeySize {
		return fmt.Errorf("JWT public key must be Ed25519")
	}

	derivedPublicKey, ok := privateKey.Public().(ed25519.PublicKey)
	if !ok {
		return fmt.Errorf("derive JWT public key from private key")
	}

	if !bytes.Equal(derivedPublicKey, publicKey) {
		return fmt.Errorf("JWT public key does not match private key")
	}

	return nil
}
