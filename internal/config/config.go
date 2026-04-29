package config

import "os"

type Config struct {
	Env  string
	HTTP HTTPConfig
   Postgres PostgresConfig
}

type HTTPConfig struct {
	Addr string
}

type PostgresConfig struct {
   DSN string
}

func Load() (Config, error) {
	cfg := Config{
		Env: getEnv("APP_ENV", "local"),
		HTTP: HTTPConfig{
			Addr: getEnv("HTTP_ADDR", ":8080"),
		},
      Postgres: PostgresConfig{
         DSN: getEnv("POSTGRES_DSN", "postgres://auth_user:auth_password@localhost:5433/auth_db?sslmode=disable"),
      },
	}

	return cfg, nil
}

func getEnv(key string, fallback string) string {
	value := os.Getenv(key)
	if value == "" {
		return fallback
	}

	return value
}
