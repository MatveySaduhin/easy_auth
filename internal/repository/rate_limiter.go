package repository

import (
	"context"
	"time"
)

const (
	LoginRateLimitScopeIP    = "ip"
	LoginRateLimitScopeEmail = "email"
)

type LoginRateLimitInput struct {
	Scope      string
	Identifier string
	Max        int
	Window     time.Duration
}

type LoginRateLimitResult struct {
	Allowed    bool
	RetryAfter time.Duration
}

type LoginRateLimiter interface {
	CheckLogin(ctx context.Context, input LoginRateLimitInput) (LoginRateLimitResult, error)
}
