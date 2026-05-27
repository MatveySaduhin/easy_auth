package security

import (
	"errors"
	"testing"
	"time"
)

func TestJWTManagerParseAccessTokenValid(t *testing.T) {
	manager := NewJWTManager("test-secret-at-least-32-characters", "easy-auth", "easy-auth-api", 15*time.Minute)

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

func TestJWTManagerParseAccessTokenInvalidSignature(t *testing.T) {
	issuer := NewJWTManager("issuer-secret-at-least-32-characters", "easy-auth", "easy-auth-api", 15*time.Minute)
	validator := NewJWTManager("validator-secret-at-least-32-characters", "easy-auth", "easy-auth-api", 15*time.Minute)

	token, _, err := issuer.IssueAccessToken("user-1", "session-1")
	if err != nil {
		t.Fatalf("IssueAccessToken() error = %v", err)
	}

	_, err = validator.ParseAccessToken(token)
	if !errors.Is(err, ErrInvalidAccessToken) {
		t.Fatalf("ParseAccessToken() error = %v, want %v", err, ErrInvalidAccessToken)
	}
}

func TestJWTManagerParseAccessTokenExpired(t *testing.T) {
	manager := NewJWTManager("test-secret-at-least-32-characters", "easy-auth", "easy-auth-api", -time.Minute)

	token, _, err := manager.IssueAccessToken("user-1", "session-1")
	if err != nil {
		t.Fatalf("IssueAccessToken() error = %v", err)
	}

	_, err = manager.ParseAccessToken(token)
	if !errors.Is(err, ErrInvalidAccessToken) {
		t.Fatalf("ParseAccessToken() error = %v, want %v", err, ErrInvalidAccessToken)
	}
}
