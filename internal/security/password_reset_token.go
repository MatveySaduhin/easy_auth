package security

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
)

const passwordResetTokenBytes = 32

type PasswordResetTokenManager struct{}

func NewPasswordResetTokenManager() PasswordResetTokenManager {
	return PasswordResetTokenManager{}
}

func (m PasswordResetTokenManager) GeneratePasswordResetToken() (string, string, error) {
	randomBytes := make([]byte, passwordResetTokenBytes)

	if _, err := rand.Read(randomBytes); err != nil {
		return "", "", fmt.Errorf("generate password reset token: %w", err)
	}

	plainToken := base64.RawURLEncoding.EncodeToString(randomBytes)
	tokenHash := HashPasswordResetToken(plainToken)

	return plainToken, tokenHash, nil
}

func (m PasswordResetTokenManager) HashPasswordResetToken(token string) string {
	return HashPasswordResetToken(token)
}

func HashPasswordResetToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}
