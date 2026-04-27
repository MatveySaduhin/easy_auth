package app

import (
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/MatveySaduhin/easy_auth/internal/config"
	httptransport "github.com/MatveySaduhin/easy_auth/internal/http"
)

type App struct {
	cfg    config.Config
	logger *slog.Logger
	server *http.Server
}

func New(cfg config.Config, logger *slog.Logger) (*App, error) {
	router := httptransport.NewRouter(logger)

	server := &http.Server{
		Addr:              cfg.HTTP.Addr,
		Handler:           router,
		ReadHeaderTimeout: 5 * time.Second,
	}

	return &App{
		cfg:    cfg,
		logger: logger,
		server: server,
	}, nil
}

func (a *App) Run() error {
	a.logger.Info("starting HTTP server", "addr", a.cfg.HTTP.Addr)

	err := a.server.ListenAndServe()
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}

	return nil
}
