package config

import (
	"fmt"
	"os"
	"strconv"
	"time"
)

type Config struct {
	Env       string
	HTTP      HTTPConfig
	Postgres  PostgresConfig
	Redis     RedisConfig
	RateLimit RateLimitConfig
	JWT       JWTConfig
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
	LoginIPMax       int
	LoginIPWindow    time.Duration
	LoginEmailMax    int
	LoginEmailWindow time.Duration
}

type JWTConfig struct {
	Secret     string
	Issuer     string
	Audience   string
	AccessTTL  time.Duration
	RefreshTTL time.Duration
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

	jwtSecret := getEnv("JWT_SECRET", "")
	if len(jwtSecret) < 32 {
		return Config{}, fmt.Errorf("JWT_SECRET must contain at least 32 characters")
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
			LoginIPMax:       loginIPMax,
			LoginIPWindow:    loginIPWindow,
			LoginEmailMax:    loginEmailMax,
			LoginEmailWindow: loginEmailWindow,
		},
		JWT: JWTConfig{
			Secret:     jwtSecret,
			Issuer:     getEnv("JWT_ISSUER", "easy-auth"),
			Audience:   getEnv("JWT_AUDIENCE", "easy-auth-api"),
			AccessTTL:  accessTTL,
			RefreshTTL: refreshTTL,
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

func getEnv(key string, fallback string) string {
	value := os.Getenv(key)
	if value == "" {
		return fallback
	}

	return value
}
