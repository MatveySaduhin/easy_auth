package app

import (
	"errors"
	"log/slog"
	"net/http"
	"time"
   "context"

   "github.com/jackc/pgx/v5/pgxpool"

	"github.com/MatveySaduhin/easy_auth/internal/config"
	httptransport "github.com/MatveySaduhin/easy_auth/internal/http"
	"github.com/MatveySaduhin/easy_auth/internal/storage/postgres"
)

type App struct {
	cfg    config.Config
	logger *slog.Logger
	server *http.Server
   db     *pgxpool.Pool
}

func New(cfg config.Config, logger *slog.Logger) (*App, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	db, err := postgres.NewPool(ctx, cfg.Postgres.DSN)
	if err != nil {
		return nil, err
	}

	logger.Info("connected to postgres")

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
		db:     db,
	}, nil
}

func (a *App) Run() error {
	defer a.db.Close()

	a.logger.Info("starting HTTP server", "addr", a.cfg.HTTP.Addr)

	err := a.server.ListenAndServe()
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}

	return nil
}
