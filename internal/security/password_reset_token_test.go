package security

import "testing"

func TestGeneratePasswordResetToken(t *testing.T) {
	manager := NewPasswordResetTokenManager()

	token, tokenHash, err := manager.GeneratePasswordResetToken()
	if err != nil {
		t.Fatalf("GeneratePasswordResetToken() error = %v", err)
	}

	if token == "" {
		t.Fatal("GeneratePasswordResetToken() token is empty")
	}

	if tokenHash != HashPasswordResetToken(token) {
		t.Fatalf("GeneratePasswordResetToken() hash = %q, want hash of returned token", tokenHash)
	}

	if tokenHash != manager.HashPasswordResetToken(token) {
		t.Fatalf("HashPasswordResetToken() = %q, want generated hash %q", manager.HashPasswordResetToken(token), tokenHash)
	}
}

func TestGeneratePasswordResetTokenDifferentEachCall(t *testing.T) {
	manager := NewPasswordResetTokenManager()

	firstToken, _, err := manager.GeneratePasswordResetToken()
	if err != nil {
		t.Fatalf("GeneratePasswordResetToken() first error = %v", err)
	}

	secondToken, _, err := manager.GeneratePasswordResetToken()
	if err != nil {
		t.Fatalf("GeneratePasswordResetToken() second error = %v", err)
	}

	if firstToken == secondToken {
		t.Fatal("GeneratePasswordResetToken() returned duplicate tokens")
	}
}
