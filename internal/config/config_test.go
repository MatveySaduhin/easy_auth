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

func TestLoadPasswordResetConfig(t *testing.T) {
	t.Setenv("JWT_SECRET", "test-secret-at-least-32-characters")
	t.Setenv("PASSWORD_RESET_TOKEN_TTL", "20m")
	t.Setenv("PASSWORD_RESET_BASE_URL", "http://localhost:3000/reset-password")
	t.Setenv("PASSWORD_RESET_NOTIFIER", "log")
	t.Setenv("PASSWORD_RESET_RATE_LIMIT_IP_MAX", "7")
	t.Setenv("PASSWORD_RESET_RATE_LIMIT_IP_WINDOW", "2m")
	t.Setenv("PASSWORD_RESET_RATE_LIMIT_EMAIL_MAX", "2")
	t.Setenv("PASSWORD_RESET_RATE_LIMIT_EMAIL_WINDOW", "30m")
	t.Setenv("PASSWORD_RESET_COMPLETE_RATE_LIMIT_IP_MAX", "6")
	t.Setenv("PASSWORD_RESET_COMPLETE_RATE_LIMIT_IP_WINDOW", "9m")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}

	if cfg.PasswordReset.TokenTTL != 20*time.Minute {
		t.Fatalf("PasswordReset.TokenTTL = %v, want %v", cfg.PasswordReset.TokenTTL, 20*time.Minute)
	}

	if cfg.PasswordReset.BaseURL != "http://localhost:3000/reset-password" {
		t.Fatalf("PasswordReset.BaseURL = %q, want %q", cfg.PasswordReset.BaseURL, "http://localhost:3000/reset-password")
	}

	if cfg.PasswordReset.Notifier != "log" {
		t.Fatalf("PasswordReset.Notifier = %q, want %q", cfg.PasswordReset.Notifier, "log")
	}

	if cfg.RateLimit.PasswordResetIPMax != 7 {
		t.Fatalf("PasswordResetIPMax = %d, want %d", cfg.RateLimit.PasswordResetIPMax, 7)
	}

	if cfg.RateLimit.PasswordResetIPWindow != 2*time.Minute {
		t.Fatalf("PasswordResetIPWindow = %v, want %v", cfg.RateLimit.PasswordResetIPWindow, 2*time.Minute)
	}

	if cfg.RateLimit.PasswordResetEmailMax != 2 {
		t.Fatalf("PasswordResetEmailMax = %d, want %d", cfg.RateLimit.PasswordResetEmailMax, 2)
	}

	if cfg.RateLimit.PasswordResetEmailWindow != 30*time.Minute {
		t.Fatalf("PasswordResetEmailWindow = %v, want %v", cfg.RateLimit.PasswordResetEmailWindow, 30*time.Minute)
	}

	if cfg.RateLimit.PasswordResetCompleteIPMax != 6 {
		t.Fatalf("PasswordResetCompleteIPMax = %d, want %d", cfg.RateLimit.PasswordResetCompleteIPMax, 6)
	}

	if cfg.RateLimit.PasswordResetCompleteIPWindow != 9*time.Minute {
		t.Fatalf("PasswordResetCompleteIPWindow = %v, want %v", cfg.RateLimit.PasswordResetCompleteIPWindow, 9*time.Minute)
	}
}

func TestLoadPasswordResetNotifierDefaultsToLog(t *testing.T) {
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}

	if cfg.PasswordReset.Notifier != "log" {
		t.Fatalf("PasswordReset.Notifier = %q, want %q", cfg.PasswordReset.Notifier, "log")
	}
}

func TestLoadInvalidPasswordResetNotifier(t *testing.T) {
	t.Setenv("PASSWORD_RESET_NOTIFIER", "unknown")

	_, err := Load()
	if err == nil {
		t.Fatal("Load() error = nil, want error")
	}

	if !strings.Contains(err.Error(), "PASSWORD_RESET_NOTIFIER must be log or smtp") {
		t.Fatalf("Load() error = %q, want invalid notifier error", err.Error())
	}
}

func TestLoadSMTPPasswordResetNotifierConfig(t *testing.T) {
	t.Setenv("PASSWORD_RESET_NOTIFIER", "smtp")
	t.Setenv("SMTP_HOST", "smtp.example.com")
	t.Setenv("SMTP_PORT", "2525")
	t.Setenv("SMTP_USERNAME", "smtp-user")
	t.Setenv("SMTP_PASSWORD", "smtp-password")
	t.Setenv("SMTP_FROM", "Auth <auth@example.com>")
	t.Setenv("SMTP_USE_TLS", "false")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}

	if cfg.PasswordReset.Notifier != "smtp" {
		t.Fatalf("PasswordReset.Notifier = %q, want smtp", cfg.PasswordReset.Notifier)
	}

	if cfg.PasswordReset.SMTP.Host != "smtp.example.com" {
		t.Fatalf("SMTP.Host = %q, want smtp.example.com", cfg.PasswordReset.SMTP.Host)
	}

	if cfg.PasswordReset.SMTP.Port != 2525 {
		t.Fatalf("SMTP.Port = %d, want 2525", cfg.PasswordReset.SMTP.Port)
	}

	if cfg.PasswordReset.SMTP.Username != "smtp-user" {
		t.Fatalf("SMTP.Username = %q, want smtp-user", cfg.PasswordReset.SMTP.Username)
	}

	if cfg.PasswordReset.SMTP.Password != "smtp-password" {
		t.Fatalf("SMTP.Password = %q, want smtp-password", cfg.PasswordReset.SMTP.Password)
	}

	if cfg.PasswordReset.SMTP.From != "Auth <auth@example.com>" {
		t.Fatalf("SMTP.From = %q, want configured sender", cfg.PasswordReset.SMTP.From)
	}

	if cfg.PasswordReset.SMTP.UseTLS {
		t.Fatal("SMTP.UseTLS = true, want false")
	}
}

func TestLoadSMTPPasswordResetNotifierRequiresHost(t *testing.T) {
	t.Setenv("PASSWORD_RESET_NOTIFIER", "smtp")
	t.Setenv("SMTP_FROM", "auth@example.com")

	_, err := Load()
	if err == nil {
		t.Fatal("Load() error = nil, want error")
	}

	if !strings.Contains(err.Error(), "SMTP_HOST must not be empty when PASSWORD_RESET_NOTIFIER=smtp") {
		t.Fatalf("Load() error = %q, want SMTP_HOST required error", err.Error())
	}
}

func TestLoadSMTPPasswordResetNotifierRequiresFrom(t *testing.T) {
	t.Setenv("PASSWORD_RESET_NOTIFIER", "smtp")
	t.Setenv("SMTP_HOST", "smtp.example.com")

	_, err := Load()
	if err == nil {
		t.Fatal("Load() error = nil, want error")
	}

	if !strings.Contains(err.Error(), "SMTP_FROM must not be empty when PASSWORD_RESET_NOTIFIER=smtp") {
		t.Fatalf("Load() error = %q, want SMTP_FROM required error", err.Error())
	}
}

func TestLoadLogPasswordResetNotifierDoesNotRequireSMTPFields(t *testing.T) {
	t.Setenv("PASSWORD_RESET_NOTIFIER", "log")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}

	if cfg.PasswordReset.Notifier != "log" {
		t.Fatalf("PasswordReset.Notifier = %q, want log", cfg.PasswordReset.Notifier)
	}
}

func TestLoadSecurityReportRateLimitConfig(t *testing.T) {
	t.Setenv("JWT_SECRET", "test-secret-at-least-32-characters")
	t.Setenv("SECURITY_REPORT_RATE_LIMIT_USER_MAX", "8")
	t.Setenv("SECURITY_REPORT_RATE_LIMIT_USER_WINDOW", "15m")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}

	if cfg.RateLimit.SecurityReportUserMax != 8 {
		t.Fatalf("SecurityReportUserMax = %d, want %d", cfg.RateLimit.SecurityReportUserMax, 8)
	}

	if cfg.RateLimit.SecurityReportUserWindow != 15*time.Minute {
		t.Fatalf("SecurityReportUserWindow = %v, want %v", cfg.RateLimit.SecurityReportUserWindow, 15*time.Minute)
	}
}

func TestLoadJWTKeyConfigDefaultsToEphemeralKeys(t *testing.T) {
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}

	if cfg.JWT.PrivateKeyFile != "" {
		t.Fatalf("JWT.PrivateKeyFile = %q, want empty", cfg.JWT.PrivateKeyFile)
	}

	if cfg.JWT.PublicKeyFile != "" {
		t.Fatalf("JWT.PublicKeyFile = %q, want empty", cfg.JWT.PublicKeyFile)
	}

	if cfg.JWT.KeyID != "local-dev-key-1" {
		t.Fatalf("JWT.KeyID = %q, want %q", cfg.JWT.KeyID, "local-dev-key-1")
	}
}

func TestLoadJWTKeyFilesConfig(t *testing.T) {
	t.Setenv("JWT_PRIVATE_KEY_FILE", "/run/secrets/jwt-private.pem")
	t.Setenv("JWT_PUBLIC_KEY_FILE", "/run/secrets/jwt-public.pem")
	t.Setenv("JWT_KEY_ID", "prod-key-1")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}

	if cfg.JWT.PrivateKeyFile != "/run/secrets/jwt-private.pem" {
		t.Fatalf("JWT.PrivateKeyFile = %q, want configured private key file", cfg.JWT.PrivateKeyFile)
	}

	if cfg.JWT.PublicKeyFile != "/run/secrets/jwt-public.pem" {
		t.Fatalf("JWT.PublicKeyFile = %q, want configured public key file", cfg.JWT.PublicKeyFile)
	}

	if cfg.JWT.KeyID != "prod-key-1" {
		t.Fatalf("JWT.KeyID = %q, want %q", cfg.JWT.KeyID, "prod-key-1")
	}
}

func TestLoadJWTPrivateKeyFileWithoutPublicKeyFile(t *testing.T) {
	t.Setenv("JWT_PRIVATE_KEY_FILE", "/run/secrets/jwt-private.pem")

	_, err := Load()
	if err == nil {
		t.Fatal("Load() error = nil, want error")
	}

	if !strings.Contains(err.Error(), "JWT_PRIVATE_KEY_FILE and JWT_PUBLIC_KEY_FILE must both be set or both be empty") {
		t.Fatalf("Load() error = %q, want paired key file error", err.Error())
	}
}

func TestLoadJWTPublicKeyFileWithoutPrivateKeyFile(t *testing.T) {
	t.Setenv("JWT_PUBLIC_KEY_FILE", "/run/secrets/jwt-public.pem")

	_, err := Load()
	if err == nil {
		t.Fatal("Load() error = nil, want error")
	}

	if !strings.Contains(err.Error(), "JWT_PRIVATE_KEY_FILE and JWT_PUBLIC_KEY_FILE must both be set or both be empty") {
		t.Fatalf("Load() error = %q, want paired key file error", err.Error())
	}
}

func TestLoadEmptyJWTKeyID(t *testing.T) {
	t.Setenv("JWT_KEY_ID", "")

	_, err := Load()
	if err == nil {
		t.Fatal("Load() error = nil, want error")
	}

	if !strings.Contains(err.Error(), "JWT_KEY_ID must not be empty") {
		t.Fatalf("Load() error = %q, want empty JWT_KEY_ID error", err.Error())
	}
}

func TestLoadAIDisabledDefaults(t *testing.T) {
	t.Setenv("JWT_SECRET", "test-secret-at-least-32-characters")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}

	if cfg.AI.Enabled {
		t.Fatal("AI.Enabled = true, want false")
	}

	if cfg.AI.Provider != "ollama" {
		t.Fatalf("AI.Provider = %q, want %q", cfg.AI.Provider, "ollama")
	}

	if cfg.AI.BaseURL != "http://127.0.0.1:11434" {
		t.Fatalf("AI.BaseURL = %q, want %q", cfg.AI.BaseURL, "http://127.0.0.1:11434")
	}

	if cfg.AI.Model != "qwen3:4b" {
		t.Fatalf("AI.Model = %q, want %q", cfg.AI.Model, "qwen3:4b")
	}

	if cfg.AI.Timeout != 30*time.Second {
		t.Fatalf("AI.Timeout = %v, want %v", cfg.AI.Timeout, 30*time.Second)
	}
}

func TestLoadAIEnabledOllamaConfig(t *testing.T) {
	t.Setenv("JWT_SECRET", "test-secret-at-least-32-characters")
	t.Setenv("AI_ENABLED", "true")
	t.Setenv("AI_PROVIDER", "ollama")
	t.Setenv("AI_BASE_URL", "http://localhost:11434")
	t.Setenv("AI_MODEL", "test-model")
	t.Setenv("AI_TIMEOUT", "5s")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}

	if !cfg.AI.Enabled {
		t.Fatal("AI.Enabled = false, want true")
	}

	if cfg.AI.Provider != "ollama" || cfg.AI.BaseURL != "http://localhost:11434" || cfg.AI.Model != "test-model" {
		t.Fatalf("AI config = %#v, want enabled ollama config", cfg.AI)
	}

	if cfg.AI.Timeout != 5*time.Second {
		t.Fatalf("AI.Timeout = %v, want %v", cfg.AI.Timeout, 5*time.Second)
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

func TestLoadInvalidAIEnabled(t *testing.T) {
	t.Setenv("JWT_SECRET", "test-secret-at-least-32-characters")
	t.Setenv("AI_ENABLED", "not-a-bool")

	_, err := Load()
	if err == nil {
		t.Fatal("Load() error = nil, want error")
	}

	if !strings.Contains(err.Error(), "parse AI_ENABLED") {
		t.Fatalf("Load() error = %q, want parse AI_ENABLED", err.Error())
	}
}

func TestLoadAIEnabledUnsupportedProvider(t *testing.T) {
	t.Setenv("JWT_SECRET", "test-secret-at-least-32-characters")
	t.Setenv("AI_ENABLED", "true")
	t.Setenv("AI_PROVIDER", "openai")

	_, err := Load()
	if err == nil {
		t.Fatal("Load() error = nil, want error")
	}

	if !strings.Contains(err.Error(), "AI_PROVIDER must be ollama") {
		t.Fatalf("Load() error = %q, want AI_PROVIDER must be ollama", err.Error())
	}
}

func TestLoadAIEnabledInvalidBaseURL(t *testing.T) {
	t.Setenv("JWT_SECRET", "test-secret-at-least-32-characters")
	t.Setenv("AI_ENABLED", "true")
	t.Setenv("AI_BASE_URL", "javascript:alert(1)")

	_, err := Load()
	if err == nil {
		t.Fatal("Load() error = nil, want error")
	}

	if !strings.Contains(err.Error(), "AI_BASE_URL must use http or https scheme") {
		t.Fatalf("Load() error = %q, want invalid AI_BASE_URL", err.Error())
	}
}

func TestLoadAIEnabledBlankModel(t *testing.T) {
	t.Setenv("JWT_SECRET", "test-secret-at-least-32-characters")
	t.Setenv("AI_ENABLED", "true")
	t.Setenv("AI_MODEL", "")

	_, err := Load()
	if err == nil {
		t.Fatal("Load() error = nil, want error")
	}

	if !strings.Contains(err.Error(), "AI_MODEL must not be empty") {
		t.Fatalf("Load() error = %q, want AI_MODEL must not be empty", err.Error())
	}
}

func TestLoadInvalidAITimeout(t *testing.T) {
	t.Setenv("JWT_SECRET", "test-secret-at-least-32-characters")
	t.Setenv("AI_TIMEOUT", "not-a-duration")

	_, err := Load()
	if err == nil {
		t.Fatal("Load() error = nil, want error")
	}

	if !strings.Contains(err.Error(), "parse AI_TIMEOUT") {
		t.Fatalf("Load() error = %q, want parse AI_TIMEOUT", err.Error())
	}
}

func TestLoadSubMillisecondAITimeout(t *testing.T) {
	t.Setenv("JWT_SECRET", "test-secret-at-least-32-characters")
	t.Setenv("AI_TIMEOUT", "1ns")

	_, err := Load()
	if err == nil {
		t.Fatal("Load() error = nil, want error")
	}

	if !strings.Contains(err.Error(), "AI_TIMEOUT must be at least 1ms") {
		t.Fatalf("Load() error = %q, want AI_TIMEOUT must be at least 1ms", err.Error())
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

func TestLoadInvalidPasswordResetTTL(t *testing.T) {
	t.Setenv("JWT_SECRET", "test-secret-at-least-32-characters")
	t.Setenv("PASSWORD_RESET_TOKEN_TTL", "not-a-duration")

	_, err := Load()
	if err == nil {
		t.Fatal("Load() error = nil, want error")
	}

	if !strings.Contains(err.Error(), "parse PASSWORD_RESET_TOKEN_TTL") {
		t.Fatalf("Load() error = %q, want parse PASSWORD_RESET_TOKEN_TTL", err.Error())
	}
}

func TestLoadSubMillisecondPasswordResetTTL(t *testing.T) {
	t.Setenv("JWT_SECRET", "test-secret-at-least-32-characters")
	t.Setenv("PASSWORD_RESET_TOKEN_TTL", "1ns")

	_, err := Load()
	if err == nil {
		t.Fatal("Load() error = nil, want error")
	}

	if !strings.Contains(err.Error(), "PASSWORD_RESET_TOKEN_TTL must be at least 1ms") {
		t.Fatalf("Load() error = %q, want PASSWORD_RESET_TOKEN_TTL must be at least 1ms", err.Error())
	}
}

func TestLoadEmptyPasswordResetBaseURL(t *testing.T) {
	t.Setenv("JWT_SECRET", "test-secret-at-least-32-characters")
	t.Setenv("PASSWORD_RESET_BASE_URL", "")

	_, err := Load()
	if err == nil {
		t.Fatal("Load() error = nil, want error")
	}

	if !strings.Contains(err.Error(), "PASSWORD_RESET_BASE_URL must not be empty") {
		t.Fatalf("Load() error = %q, want PASSWORD_RESET_BASE_URL must not be empty", err.Error())
	}
}

func TestLoadMalformedPasswordResetBaseURL(t *testing.T) {
	t.Setenv("JWT_SECRET", "test-secret-at-least-32-characters")
	t.Setenv("PASSWORD_RESET_BASE_URL", "http://[::1")

	_, err := Load()
	if err == nil {
		t.Fatal("Load() error = nil, want error")
	}

	if !strings.Contains(err.Error(), "parse PASSWORD_RESET_BASE_URL") {
		t.Fatalf("Load() error = %q, want parse PASSWORD_RESET_BASE_URL", err.Error())
	}
}

func TestLoadPasswordResetBaseURLMissingSchemeOrHost(t *testing.T) {
	tests := []struct {
		name      string
		baseURL   string
		wantError string
	}{
		{
			name:      "missing scheme",
			baseURL:   "localhost:3000/reset-password",
			wantError: "PASSWORD_RESET_BASE_URL must use http or https scheme",
		},
		{
			name:      "missing host",
			baseURL:   "https:///reset-password",
			wantError: "PASSWORD_RESET_BASE_URL must include a host",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("JWT_SECRET", "test-secret-at-least-32-characters")
			t.Setenv("PASSWORD_RESET_BASE_URL", tt.baseURL)

			_, err := Load()
			if err == nil {
				t.Fatal("Load() error = nil, want error")
			}

			if !strings.Contains(err.Error(), tt.wantError) {
				t.Fatalf("Load() error = %q, want %q", err.Error(), tt.wantError)
			}
		})
	}
}

func TestLoadUnsupportedPasswordResetBaseURLScheme(t *testing.T) {
	t.Setenv("JWT_SECRET", "test-secret-at-least-32-characters")
	t.Setenv("PASSWORD_RESET_BASE_URL", "javascript:alert(1)")

	_, err := Load()
	if err == nil {
		t.Fatal("Load() error = nil, want error")
	}

	if !strings.Contains(err.Error(), "PASSWORD_RESET_BASE_URL must use http or https scheme") {
		t.Fatalf("Load() error = %q, want PASSWORD_RESET_BASE_URL must use http or https scheme", err.Error())
	}
}

func TestLoadNonPositivePasswordResetRateLimitMax(t *testing.T) {
	t.Setenv("JWT_SECRET", "test-secret-at-least-32-characters")
	t.Setenv("PASSWORD_RESET_RATE_LIMIT_EMAIL_MAX", "0")

	_, err := Load()
	if err == nil {
		t.Fatal("Load() error = nil, want error")
	}

	if !strings.Contains(err.Error(), "PASSWORD_RESET_RATE_LIMIT_EMAIL_MAX must be positive") {
		t.Fatalf("Load() error = %q, want PASSWORD_RESET_RATE_LIMIT_EMAIL_MAX must be positive", err.Error())
	}
}

func TestLoadSubMillisecondPasswordResetRateLimitDuration(t *testing.T) {
	t.Setenv("JWT_SECRET", "test-secret-at-least-32-characters")
	t.Setenv("PASSWORD_RESET_RATE_LIMIT_IP_WINDOW", "1ns")

	_, err := Load()
	if err == nil {
		t.Fatal("Load() error = nil, want error")
	}

	if !strings.Contains(err.Error(), "PASSWORD_RESET_RATE_LIMIT_IP_WINDOW must be at least 1ms") {
		t.Fatalf("Load() error = %q, want PASSWORD_RESET_RATE_LIMIT_IP_WINDOW must be at least 1ms", err.Error())
	}
}

func TestLoadInvalidPasswordResetCompleteRateLimitMax(t *testing.T) {
	t.Setenv("JWT_SECRET", "test-secret-at-least-32-characters")
	t.Setenv("PASSWORD_RESET_COMPLETE_RATE_LIMIT_IP_MAX", "not-an-int")

	_, err := Load()
	if err == nil {
		t.Fatal("Load() error = nil, want error")
	}

	if !strings.Contains(err.Error(), "parse PASSWORD_RESET_COMPLETE_RATE_LIMIT_IP_MAX") {
		t.Fatalf("Load() error = %q, want parse PASSWORD_RESET_COMPLETE_RATE_LIMIT_IP_MAX", err.Error())
	}
}

func TestLoadNonPositivePasswordResetCompleteRateLimitMax(t *testing.T) {
	t.Setenv("JWT_SECRET", "test-secret-at-least-32-characters")
	t.Setenv("PASSWORD_RESET_COMPLETE_RATE_LIMIT_IP_MAX", "0")

	_, err := Load()
	if err == nil {
		t.Fatal("Load() error = nil, want error")
	}

	if !strings.Contains(err.Error(), "PASSWORD_RESET_COMPLETE_RATE_LIMIT_IP_MAX must be positive") {
		t.Fatalf("Load() error = %q, want PASSWORD_RESET_COMPLETE_RATE_LIMIT_IP_MAX must be positive", err.Error())
	}
}

func TestLoadInvalidPasswordResetCompleteRateLimitDuration(t *testing.T) {
	t.Setenv("JWT_SECRET", "test-secret-at-least-32-characters")
	t.Setenv("PASSWORD_RESET_COMPLETE_RATE_LIMIT_IP_WINDOW", "not-a-duration")

	_, err := Load()
	if err == nil {
		t.Fatal("Load() error = nil, want error")
	}

	if !strings.Contains(err.Error(), "parse PASSWORD_RESET_COMPLETE_RATE_LIMIT_IP_WINDOW") {
		t.Fatalf("Load() error = %q, want parse PASSWORD_RESET_COMPLETE_RATE_LIMIT_IP_WINDOW", err.Error())
	}
}

func TestLoadSubMillisecondPasswordResetCompleteRateLimitDuration(t *testing.T) {
	t.Setenv("JWT_SECRET", "test-secret-at-least-32-characters")
	t.Setenv("PASSWORD_RESET_COMPLETE_RATE_LIMIT_IP_WINDOW", "1ns")

	_, err := Load()
	if err == nil {
		t.Fatal("Load() error = nil, want error")
	}

	if !strings.Contains(err.Error(), "PASSWORD_RESET_COMPLETE_RATE_LIMIT_IP_WINDOW must be at least 1ms") {
		t.Fatalf("Load() error = %q, want PASSWORD_RESET_COMPLETE_RATE_LIMIT_IP_WINDOW must be at least 1ms", err.Error())
	}
}

func TestLoadInvalidSecurityReportRateLimitMax(t *testing.T) {
	t.Setenv("JWT_SECRET", "test-secret-at-least-32-characters")
	t.Setenv("SECURITY_REPORT_RATE_LIMIT_USER_MAX", "not-an-int")

	_, err := Load()
	if err == nil {
		t.Fatal("Load() error = nil, want error")
	}

	if !strings.Contains(err.Error(), "parse SECURITY_REPORT_RATE_LIMIT_USER_MAX") {
		t.Fatalf("Load() error = %q, want parse SECURITY_REPORT_RATE_LIMIT_USER_MAX", err.Error())
	}
}

func TestLoadNonPositiveSecurityReportRateLimitMax(t *testing.T) {
	t.Setenv("JWT_SECRET", "test-secret-at-least-32-characters")
	t.Setenv("SECURITY_REPORT_RATE_LIMIT_USER_MAX", "0")

	_, err := Load()
	if err == nil {
		t.Fatal("Load() error = nil, want error")
	}

	if !strings.Contains(err.Error(), "SECURITY_REPORT_RATE_LIMIT_USER_MAX must be positive") {
		t.Fatalf("Load() error = %q, want SECURITY_REPORT_RATE_LIMIT_USER_MAX must be positive", err.Error())
	}
}

func TestLoadInvalidSecurityReportRateLimitDuration(t *testing.T) {
	t.Setenv("JWT_SECRET", "test-secret-at-least-32-characters")
	t.Setenv("SECURITY_REPORT_RATE_LIMIT_USER_WINDOW", "not-a-duration")

	_, err := Load()
	if err == nil {
		t.Fatal("Load() error = nil, want error")
	}

	if !strings.Contains(err.Error(), "parse SECURITY_REPORT_RATE_LIMIT_USER_WINDOW") {
		t.Fatalf("Load() error = %q, want parse SECURITY_REPORT_RATE_LIMIT_USER_WINDOW", err.Error())
	}
}

func TestLoadSubMillisecondSecurityReportRateLimitDuration(t *testing.T) {
	t.Setenv("JWT_SECRET", "test-secret-at-least-32-characters")
	t.Setenv("SECURITY_REPORT_RATE_LIMIT_USER_WINDOW", "1ns")

	_, err := Load()
	if err == nil {
		t.Fatal("Load() error = nil, want error")
	}

	if !strings.Contains(err.Error(), "SECURITY_REPORT_RATE_LIMIT_USER_WINDOW must be at least 1ms") {
		t.Fatalf("Load() error = %q, want SECURITY_REPORT_RATE_LIMIT_USER_WINDOW must be at least 1ms", err.Error())
	}
}
