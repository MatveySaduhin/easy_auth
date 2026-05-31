package redisstore

import (
	"testing"

	"github.com/MatveySaduhin/easy_auth/internal/repository"
)

func TestRateLimitKeySecurityReportUser(t *testing.T) {
	key, err := rateLimitKey(
		repository.RateLimitActionSecurityReport,
		repository.RateLimitScopeUser,
		"user-1",
	)
	if err != nil {
		t.Fatalf("rateLimitKey() error = %v", err)
	}

	want := "easy_auth:ratelimit:security_report:user:user-1"
	if key != want {
		t.Fatalf("rateLimitKey() = %q, want %q", key, want)
	}
}

func TestRateLimitKeyRejectsUnknownAction(t *testing.T) {
	_, err := rateLimitKey("unknown", repository.RateLimitScopeUser, "user-1")
	if err == nil {
		t.Fatal("rateLimitKey() error = nil, want error")
	}
}

func TestRateLimitKeyRejectsUnknownScope(t *testing.T) {
	_, err := rateLimitKey(repository.RateLimitActionSecurityReport, "unknown", "user-1")
	if err == nil {
		t.Fatal("rateLimitKey() error = nil, want error")
	}
}
