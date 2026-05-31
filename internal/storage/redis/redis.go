package redisstore

import (
	"context"
	"fmt"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/MatveySaduhin/easy_auth/internal/config"
	"github.com/MatveySaduhin/easy_auth/internal/repository"
)

const loginRateLimitScript = `
local count = redis.call("INCR", KEYS[1])
if count == 1 then
	redis.call("PEXPIRE", KEYS[1], ARGV[2])
end
local ttl = redis.call("PTTL", KEYS[1])
local allowed = 0
if count <= tonumber(ARGV[1]) then
	allowed = 1
end
return {allowed, ttl}
`

func NewClient(ctx context.Context, cfg config.RedisConfig) (*redis.Client, error) {
	client := redis.NewClient(&redis.Options{
		Addr:     cfg.Addr,
		Password: cfg.Password,
		DB:       cfg.DB,
	})

	if err := client.Ping(ctx).Err(); err != nil {
		if closeErr := client.Close(); closeErr != nil {
			return nil, fmt.Errorf("ping redis: %w; close redis client: %v", err, closeErr)
		}

		return nil, fmt.Errorf("ping redis: %w", err)
	}

	return client, nil
}

type RateLimiter struct {
	client *redis.Client
}

func NewRateLimiter(client *redis.Client) *RateLimiter {
	return &RateLimiter{
		client: client,
	}
}

func (l *RateLimiter) Check(
	ctx context.Context,
	input repository.RateLimitInput,
) (repository.RateLimitResult, error) {
	key, err := rateLimitKey(input.Action, input.Scope, input.Identifier)
	if err != nil {
		return repository.RateLimitResult{}, err
	}

	result, err := l.client.Eval(
		ctx,
		loginRateLimitScript,
		[]string{key},
		input.Max,
		input.Window.Milliseconds(),
	).Result()
	if err != nil {
		return repository.RateLimitResult{}, fmt.Errorf("check rate limit: %w", err)
	}

	values, ok := result.([]any)
	if !ok || len(values) != 2 {
		return repository.RateLimitResult{}, fmt.Errorf("check rate limit: unexpected redis result %T", result)
	}

	allowed, err := redisInt(values[0])
	if err != nil {
		return repository.RateLimitResult{}, fmt.Errorf("parse rate limit allowed: %w", err)
	}

	ttlMillis, err := redisInt(values[1])
	if err != nil {
		return repository.RateLimitResult{}, fmt.Errorf("parse rate limit ttl: %w", err)
	}

	retryAfter := time.Duration(ttlMillis) * time.Millisecond
	if retryAfter < 0 {
		retryAfter = 0
	}

	return repository.RateLimitResult{
		Allowed:    allowed == 1,
		RetryAfter: retryAfter,
	}, nil
}

func rateLimitKey(action string, scope string, identifier string) (string, error) {
	switch action {
	case repository.RateLimitActionLogin,
		repository.RateLimitActionPasswordReset,
		repository.RateLimitActionPasswordResetComplete,
		repository.RateLimitActionSecurityReport:
	default:
		return "", fmt.Errorf("unknown rate limit action %q", action)
	}

	switch scope {
	case repository.RateLimitScopeIP, repository.RateLimitScopeEmail, repository.RateLimitScopeUser:
		return "easy_auth:ratelimit:" + action + ":" + scope + ":" + identifier, nil
	default:
		return "", fmt.Errorf("unknown rate limit scope %q", scope)
	}
}

func redisInt(value any) (int64, error) {
	switch v := value.(type) {
	case int64:
		return v, nil
	case int:
		return int64(v), nil
	default:
		return 0, fmt.Errorf("unexpected integer type %T", value)
	}
}
