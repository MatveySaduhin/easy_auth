package config

import "os"

type Config struct {
	Env  string
	HTTP HTTPConfig
}

type HTTPConfig struct {
	Addr string
}

func Load() (Config, error) {
	cfg := Config{
		Env: getEnv("APP_ENV", "local"),
		HTTP: HTTPConfig{
			Addr: getEnv("HTTP_ADDR", ":8080"),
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
