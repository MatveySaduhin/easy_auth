package main

import (
	"log/slog"
	"os"

	"github.com/MatveySaduhin/easy_auth/internal/app"
	"github.com/MatveySaduhin/easy_auth/internal/config"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{
		Level: slog.LevelInfo,
	}))

	cfg, err := config.Load()
	if err != nil {
		logger.Error("failed to load config", "error", err)
		os.Exit(1)
	}

	application, err := app.New(cfg, logger)
	if err != nil {
		logger.Error("failed to initialize application", "error", err)
		os.Exit(1)
	}

	if err := application.Run(); err != nil {
		logger.Error("application stopped with error", "error", err)
		os.Exit(1)
	}
}
