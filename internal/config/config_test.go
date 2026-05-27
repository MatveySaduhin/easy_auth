package config

import (
	"strings"
	"testing"
	"time"
)

func TestLoadRedisConfig(t *testing.T) {
	t.Setenv("JWT_SECRET", "test-secret-at-least-32-characters")
	t.Setenv("REDIS_ADDR", "127.0.0.1:6380")
	t.Setenv("REDIS_PASSWORD", "test-password")
	t.Setenv("REDIS_DB", "2")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}

	if cfg.Redis.Addr != "127.0.0.1:6380" {
		t.Fatalf("Redis.Addr = %q, want %q", cfg.Redis.Addr, "127.0.0.1:6380")
	}

	if cfg.Redis.Password != "test-password" {
		t.Fatalf("Redis.Password = %q, want %q", cfg.Redis.Password, "test-password")
	}

	if cfg.Redis.DB != 2 {
		t.Fatalf("Redis.DB = %d, want %d", cfg.Redis.DB, 2)
	}
}

func TestLoadLoginRateLimitConfig(t *testing.T) {
	t.Setenv("JWT_SECRET", "test-secret-at-least-32-characters")
	t.Setenv("LOGIN_RATE_LIMIT_IP_MAX", "10")
	t.Setenv("LOGIN_RATE_LIMIT_IP_WINDOW", "30s")
	t.Setenv("LOGIN_RATE_LIMIT_EMAIL_MAX", "3")
	t.Setenv("LOGIN_RATE_LIMIT_EMAIL_WINDOW", "5m")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}

	if cfg.RateLimit.LoginIPMax != 10 {
		t.Fatalf("LoginIPMax = %d, want %d", cfg.RateLimit.LoginIPMax, 10)
	}

	if cfg.RateLimit.LoginIPWindow != 30*time.Second {
		t.Fatalf("LoginIPWindow = %v, want %v", cfg.RateLimit.LoginIPWindow, 30*time.Second)
	}

	if cfg.RateLimit.LoginEmailMax != 3 {
		t.Fatalf("LoginEmailMax = %d, want %d", cfg.RateLimit.LoginEmailMax, 3)
	}

	if cfg.RateLimit.LoginEmailWindow != 5*time.Minute {
		t.Fatalf("LoginEmailWindow = %v, want %v", cfg.RateLimit.LoginEmailWindow, 5*time.Minute)
	}
}

func TestLoadInvalidRedisDB(t *testing.T) {
	t.Setenv("JWT_SECRET", "test-secret-at-least-32-characters")
	t.Setenv("REDIS_DB", "not-an-int")

	_, err := Load()
	if err == nil {
		t.Fatal("Load() error = nil, want error")
	}

	if !strings.Contains(err.Error(), "parse REDIS_DB") {
		t.Fatalf("Load() error = %q, want parse REDIS_DB", err.Error())
	}
}

func TestLoadInvalidLoginRateLimitMax(t *testing.T) {
	t.Setenv("JWT_SECRET", "test-secret-at-least-32-characters")
	t.Setenv("LOGIN_RATE_LIMIT_IP_MAX", "not-an-int")

	_, err := Load()
	if err == nil {
		t.Fatal("Load() error = nil, want error")
	}

	if !strings.Contains(err.Error(), "parse LOGIN_RATE_LIMIT_IP_MAX") {
		t.Fatalf("Load() error = %q, want parse LOGIN_RATE_LIMIT_IP_MAX", err.Error())
	}
}

func TestLoadInvalidLoginRateLimitDuration(t *testing.T) {
	t.Setenv("JWT_SECRET", "test-secret-at-least-32-characters")
	t.Setenv("LOGIN_RATE_LIMIT_EMAIL_WINDOW", "not-a-duration")

	_, err := Load()
	if err == nil {
		t.Fatal("Load() error = nil, want error")
	}

	if !strings.Contains(err.Error(), "parse LOGIN_RATE_LIMIT_EMAIL_WINDOW") {
		t.Fatalf("Load() error = %q, want parse LOGIN_RATE_LIMIT_EMAIL_WINDOW", err.Error())
	}
}

func TestLoadNonPositiveLoginRateLimitMax(t *testing.T) {
	t.Setenv("JWT_SECRET", "test-secret-at-least-32-characters")
	t.Setenv("LOGIN_RATE_LIMIT_EMAIL_MAX", "0")

	_, err := Load()
	if err == nil {
		t.Fatal("Load() error = nil, want error")
	}

	if !strings.Contains(err.Error(), "LOGIN_RATE_LIMIT_EMAIL_MAX must be positive") {
		t.Fatalf("Load() error = %q, want LOGIN_RATE_LIMIT_EMAIL_MAX must be positive", err.Error())
	}
}

func TestLoadNegativeLoginRateLimitMax(t *testing.T) {
	t.Setenv("JWT_SECRET", "test-secret-at-least-32-characters")
	t.Setenv("LOGIN_RATE_LIMIT_IP_MAX", "-1")

	_, err := Load()
	if err == nil {
		t.Fatal("Load() error = nil, want error")
	}

	if !strings.Contains(err.Error(), "LOGIN_RATE_LIMIT_IP_MAX must be positive") {
		t.Fatalf("Load() error = %q, want LOGIN_RATE_LIMIT_IP_MAX must be positive", err.Error())
	}
}

func TestLoadNonPositiveLoginRateLimitDuration(t *testing.T) {
	t.Setenv("JWT_SECRET", "test-secret-at-least-32-characters")
	t.Setenv("LOGIN_RATE_LIMIT_IP_WINDOW", "0s")

	_, err := Load()
	if err == nil {
		t.Fatal("Load() error = nil, want error")
	}

	if !strings.Contains(err.Error(), "LOGIN_RATE_LIMIT_IP_WINDOW must be at least 1ms") {
		t.Fatalf("Load() error = %q, want LOGIN_RATE_LIMIT_IP_WINDOW must be at least 1ms", err.Error())
	}
}

func TestLoadNegativeLoginRateLimitDuration(t *testing.T) {
	t.Setenv("JWT_SECRET", "test-secret-at-least-32-characters")
	t.Setenv("LOGIN_RATE_LIMIT_EMAIL_WINDOW", "-1s")

	_, err := Load()
	if err == nil {
		t.Fatal("Load() error = nil, want error")
	}

	if !strings.Contains(err.Error(), "LOGIN_RATE_LIMIT_EMAIL_WINDOW must be at least 1ms") {
		t.Fatalf("Load() error = %q, want LOGIN_RATE_LIMIT_EMAIL_WINDOW must be at least 1ms", err.Error())
	}
}

func TestLoadSubMillisecondLoginRateLimitDuration(t *testing.T) {
	t.Setenv("JWT_SECRET", "test-secret-at-least-32-characters")
	t.Setenv("LOGIN_RATE_LIMIT_IP_WINDOW", "1ns")

	_, err := Load()
	if err == nil {
		t.Fatal("Load() error = nil, want error")
	}

	if !strings.Contains(err.Error(), "LOGIN_RATE_LIMIT_IP_WINDOW must be at least 1ms") {
		t.Fatalf("Load() error = %q, want LOGIN_RATE_LIMIT_IP_WINDOW must be at least 1ms", err.Error())
	}
}
