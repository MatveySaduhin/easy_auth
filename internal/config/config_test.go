package config

import (
	"strings"
	"testing"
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
