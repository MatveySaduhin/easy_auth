package config

import (
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

type Config struct {
	Env           string
	HTTP          HTTPConfig
	Postgres      PostgresConfig
	Redis         RedisConfig
	RateLimit     RateLimitConfig
	PasswordReset PasswordResetConfig
	AI            AIConfig
	JWT           JWTConfig
}

type HTTPConfig struct {
	Addr string
}

type PostgresConfig struct {
	DSN string
}

type RedisConfig struct {
	Addr     string
	Password string
	DB       int
}

type RateLimitConfig struct {
	LoginIPMax                    int
	LoginIPWindow                 time.Duration
	LoginEmailMax                 int
	LoginEmailWindow              time.Duration
	PasswordResetIPMax            int
	PasswordResetIPWindow         time.Duration
	PasswordResetEmailMax         int
	PasswordResetEmailWindow      time.Duration
	PasswordResetCompleteIPMax    int
	PasswordResetCompleteIPWindow time.Duration
	SecurityReportUserMax         int
	SecurityReportUserWindow      time.Duration
}

type PasswordResetConfig struct {
	TokenTTL time.Duration
	BaseURL  string
	Notifier string
	SMTP     SMTPConfig
}

type SMTPConfig struct {
	Host     string
	Port     int
	Username string
	Password string
	From     string
	UseTLS   bool
}

type AIConfig struct {
	Enabled  bool
	Provider string
	BaseURL  string
	Model    string
	Timeout  time.Duration
}

type JWTConfig struct {
	Secret         string
	PrivateKeyFile string
	PublicKeyFile  string
	KeyID          string
	Issuer         string
	Audience       string
	AccessTTL      time.Duration
	RefreshTTL     time.Duration
}

func Load() (Config, error) {
	accessTTL, err := time.ParseDuration(getEnv("JWT_ACCESS_TTL", "15m"))
	if err != nil {
		return Config{}, fmt.Errorf("parse JWT_ACCESS_TTL: %w", err)
	}

	refreshTTL, err := time.ParseDuration(getEnv("JWT_REFRESH_TTL", "720h"))
	if err != nil {
		return Config{}, fmt.Errorf("parse JWT_REFRESH_TTL: %w", err)
	}

	redisDB, err := strconv.Atoi(getEnv("REDIS_DB", "0"))
	if err != nil {
		return Config{}, fmt.Errorf("parse REDIS_DB: %w", err)
	}

	loginIPMax, err := parsePositiveInt("LOGIN_RATE_LIMIT_IP_MAX", "20")
	if err != nil {
		return Config{}, err
	}

	loginIPWindow, err := parsePositiveDuration("LOGIN_RATE_LIMIT_IP_WINDOW", "1m")
	if err != nil {
		return Config{}, err
	}

	loginEmailMax, err := parsePositiveInt("LOGIN_RATE_LIMIT_EMAIL_MAX", "5")
	if err != nil {
		return Config{}, err
	}

	loginEmailWindow, err := parsePositiveDuration("LOGIN_RATE_LIMIT_EMAIL_WINDOW", "10m")
	if err != nil {
		return Config{}, err
	}

	passwordResetTTL, err := parsePositiveDuration("PASSWORD_RESET_TOKEN_TTL", "15m")
	if err != nil {
		return Config{}, err
	}

	passwordResetBaseURL := getEnvAllowEmpty("PASSWORD_RESET_BASE_URL", "http://localhost:3000/reset-password")
	if err := validateWebURL("PASSWORD_RESET_BASE_URL", passwordResetBaseURL); err != nil {
		return Config{}, err
	}

	passwordResetNotifier := getEnv("PASSWORD_RESET_NOTIFIER", "log")
	if passwordResetNotifier != "log" && passwordResetNotifier != "smtp" {
		return Config{}, fmt.Errorf("PASSWORD_RESET_NOTIFIER must be log or smtp")
	}

	smtpPort, err := strconv.Atoi(getEnv("SMTP_PORT", "587"))
	if err != nil {
		return Config{}, fmt.Errorf("parse SMTP_PORT: %w", err)
	}
	if smtpPort <= 0 {
		return Config{}, fmt.Errorf("SMTP_PORT must be positive")
	}

	smtpUseTLS, err := strconv.ParseBool(getEnv("SMTP_USE_TLS", "true"))
	if err != nil {
		return Config{}, fmt.Errorf("parse SMTP_USE_TLS: %w", err)
	}

	smtpHost := getEnvAllowEmpty("SMTP_HOST", "")
	smtpFrom := getEnvAllowEmpty("SMTP_FROM", "")
	if passwordResetNotifier == "smtp" {
		if strings.TrimSpace(smtpHost) == "" {
			return Config{}, fmt.Errorf("SMTP_HOST must not be empty when PASSWORD_RESET_NOTIFIER=smtp")
		}

		if strings.TrimSpace(smtpFrom) == "" {
			return Config{}, fmt.Errorf("SMTP_FROM must not be empty when PASSWORD_RESET_NOTIFIER=smtp")
		}
	}

	passwordResetIPMax, err := parsePositiveInt("PASSWORD_RESET_RATE_LIMIT_IP_MAX", "10")
	if err != nil {
		return Config{}, err
	}

	passwordResetIPWindow, err := parsePositiveDuration("PASSWORD_RESET_RATE_LIMIT_IP_WINDOW", "10m")
	if err != nil {
		return Config{}, err
	}

	passwordResetEmailMax, err := parsePositiveInt("PASSWORD_RESET_RATE_LIMIT_EMAIL_MAX", "3")
	if err != nil {
		return Config{}, err
	}

	passwordResetEmailWindow, err := parsePositiveDuration("PASSWORD_RESET_RATE_LIMIT_EMAIL_WINDOW", "1h")
	if err != nil {
		return Config{}, err
	}

	passwordResetCompleteIPMax, err := parsePositiveInt("PASSWORD_RESET_COMPLETE_RATE_LIMIT_IP_MAX", "10")
	if err != nil {
		return Config{}, err
	}

	passwordResetCompleteIPWindow, err := parsePositiveDuration("PASSWORD_RESET_COMPLETE_RATE_LIMIT_IP_WINDOW", "10m")
	if err != nil {
		return Config{}, err
	}

	securityReportUserMax, err := parsePositiveInt("SECURITY_REPORT_RATE_LIMIT_USER_MAX", "5")
	if err != nil {
		return Config{}, err
	}

	securityReportUserWindow, err := parsePositiveDuration("SECURITY_REPORT_RATE_LIMIT_USER_WINDOW", "10m")
	if err != nil {
		return Config{}, err
	}

	aiEnabled, err := strconv.ParseBool(getEnv("AI_ENABLED", "false"))
	if err != nil {
		return Config{}, fmt.Errorf("parse AI_ENABLED: %w", err)
	}

	aiTimeout, err := parsePositiveDuration("AI_TIMEOUT", "30s")
	if err != nil {
		return Config{}, err
	}

	aiProvider := getEnv("AI_PROVIDER", "ollama")
	aiBaseURL := getEnvAllowEmpty("AI_BASE_URL", "http://127.0.0.1:11434")
	aiModel := getEnvAllowEmpty("AI_MODEL", "qwen3:4b")
	if aiEnabled {
		if aiProvider != "ollama" {
			return Config{}, fmt.Errorf("AI_PROVIDER must be ollama")
		}

		if err := validateWebURL("AI_BASE_URL", aiBaseURL); err != nil {
			return Config{}, err
		}

		if aiModel == "" {
			return Config{}, fmt.Errorf("AI_MODEL must not be empty")
		}
	}

	jwtPrivateKeyFile := getEnvAllowEmpty("JWT_PRIVATE_KEY_FILE", "")
	jwtPublicKeyFile := getEnvAllowEmpty("JWT_PUBLIC_KEY_FILE", "")
	if (jwtPrivateKeyFile == "") != (jwtPublicKeyFile == "") {
		return Config{}, fmt.Errorf("JWT_PRIVATE_KEY_FILE and JWT_PUBLIC_KEY_FILE must both be set or both be empty")
	}

	jwtKeyID := getEnv("JWT_KEY_ID", "local-dev-key-1")
	if value, ok := os.LookupEnv("JWT_KEY_ID"); ok {
		jwtKeyID = value
	}
	if strings.TrimSpace(jwtKeyID) == "" {
		return Config{}, fmt.Errorf("JWT_KEY_ID must not be empty")
	}

	cfg := Config{
		Env: getEnv("APP_ENV", "local"),
		HTTP: HTTPConfig{
			Addr: getEnv("HTTP_ADDR", ":8080"),
		},
		Postgres: PostgresConfig{
			DSN: getEnv(
				"POSTGRES_DSN",
				"postgres://auth_user:auth_password@127.0.0.1:5433/auth_db?sslmode=disable",
			),
		},
		Redis: RedisConfig{
			Addr:     getEnv("REDIS_ADDR", "127.0.0.1:6379"),
			Password: getEnv("REDIS_PASSWORD", ""),
			DB:       redisDB,
		},
		RateLimit: RateLimitConfig{
			LoginIPMax:                    loginIPMax,
			LoginIPWindow:                 loginIPWindow,
			LoginEmailMax:                 loginEmailMax,
			LoginEmailWindow:              loginEmailWindow,
			PasswordResetIPMax:            passwordResetIPMax,
			PasswordResetIPWindow:         passwordResetIPWindow,
			PasswordResetEmailMax:         passwordResetEmailMax,
			PasswordResetEmailWindow:      passwordResetEmailWindow,
			PasswordResetCompleteIPMax:    passwordResetCompleteIPMax,
			PasswordResetCompleteIPWindow: passwordResetCompleteIPWindow,
			SecurityReportUserMax:         securityReportUserMax,
			SecurityReportUserWindow:      securityReportUserWindow,
		},
		PasswordReset: PasswordResetConfig{
			TokenTTL: passwordResetTTL,
			BaseURL:  passwordResetBaseURL,
			Notifier: passwordResetNotifier,
			SMTP: SMTPConfig{
				Host:     smtpHost,
				Port:     smtpPort,
				Username: getEnvAllowEmpty("SMTP_USERNAME", ""),
				Password: getEnvAllowEmpty("SMTP_PASSWORD", ""),
				From:     smtpFrom,
				UseTLS:   smtpUseTLS,
			},
		},
		AI: AIConfig{
			Enabled:  aiEnabled,
			Provider: aiProvider,
			BaseURL:  aiBaseURL,
			Model:    aiModel,
			Timeout:  aiTimeout,
		},
		JWT: JWTConfig{
			Secret:         getEnvAllowEmpty("JWT_SECRET", ""),
			PrivateKeyFile: jwtPrivateKeyFile,
			PublicKeyFile:  jwtPublicKeyFile,
			KeyID:          jwtKeyID,
			Issuer:         getEnv("JWT_ISSUER", "easy-auth"),
			Audience:       getEnv("JWT_AUDIENCE", "easy-auth-api"),
			AccessTTL:      accessTTL,
			RefreshTTL:     refreshTTL,
		},
	}

	return cfg, nil
}

func parsePositiveInt(key string, fallback string) (int, error) {
	value, err := strconv.Atoi(getEnv(key, fallback))
	if err != nil {
		return 0, fmt.Errorf("parse %s: %w", key, err)
	}

	if value <= 0 {
		return 0, fmt.Errorf("%s must be positive", key)
	}

	return value, nil
}

func parsePositiveDuration(key string, fallback string) (time.Duration, error) {
	value, err := time.ParseDuration(getEnv(key, fallback))
	if err != nil {
		return 0, fmt.Errorf("parse %s: %w", key, err)
	}

	if value < time.Millisecond {
		return 0, fmt.Errorf("%s must be at least 1ms", key)
	}

	return value, nil
}

func validateWebURL(key string, value string) error {
	if value == "" {
		return fmt.Errorf("%s must not be empty", key)
	}

	parsed, err := url.Parse(value)
	if err != nil {
		return fmt.Errorf("parse %s: %w", key, err)
	}

	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return fmt.Errorf("%s must use http or https scheme", key)
	}

	if parsed.Host == "" {
		return fmt.Errorf("%s must include a host", key)
	}

	return nil
}

func getEnv(key string, fallback string) string {
	value := os.Getenv(key)
	if value == "" {
		return fallback
	}

	return value
}

func getEnvAllowEmpty(key string, fallback string) string {
	value, ok := os.LookupEnv(key)
	if !ok {
		return fallback
	}

	return value
}
