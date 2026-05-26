package security

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
)

const refreshTokenBytes = 32

func GenerateRefreshToken() (string, string, error) {
	randomBytes := make([]byte, refreshTokenBytes)

	if _, err := rand.Read(randomBytes); err != nil {
		return "", "", fmt.Errorf("generate refresh token: %w", err)
	}

	plainToken := base64.RawURLEncoding.EncodeToString(randomBytes)
	tokenHash := HashRefreshToken(plainToken)

	return plainToken, tokenHash, nil
}

func HashRefreshToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}
