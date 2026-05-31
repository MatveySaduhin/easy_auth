package repository

import (
	"context"
	"time"
)

const (
	RateLimitActionLogin                 = "login"
	RateLimitActionPasswordReset         = "password_reset"
	RateLimitActionPasswordResetComplete = "password_reset_complete"
	RateLimitActionSecurityReport        = "security_report"

	RateLimitScopeIP    = "ip"
	RateLimitScopeEmail = "email"
	RateLimitScopeUser  = "user"
)

type RateLimitInput struct {
	Action     string
	Scope      string
	Identifier string
	Max        int
	Window     time.Duration
}

type RateLimitResult struct {
	Allowed    bool
	RetryAfter time.Duration
}

type RateLimiter interface {
	Check(ctx context.Context, input RateLimitInput) (RateLimitResult, error)
}
