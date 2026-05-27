package app

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/MatveySaduhin/easy_auth/internal/config"
	httptransport "github.com/MatveySaduhin/easy_auth/internal/http"
	"github.com/MatveySaduhin/easy_auth/internal/security"
	"github.com/MatveySaduhin/easy_auth/internal/service"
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

	userRepository := postgres.NewUserRepository(db)
	sessionRepository := postgres.NewSessionRepository(db)
	auditRepository := postgres.NewAuditRepository(db)

	passwordHasher := security.NewBcryptHasher()
	tokenManager := security.NewJWTManager(
		cfg.JWT.Secret,
		cfg.JWT.Issuer,
		cfg.JWT.Audience,
		cfg.JWT.AccessTTL,
	)

	authService := service.NewAuthService(
		userRepository,
		sessionRepository,
		auditRepository,
		passwordHasher,
		tokenManager,
		cfg.JWT.RefreshTTL,
	)

	authHandler := httptransport.NewAuthHandler(authService, logger)

	router := httptransport.NewRouter(logger, authHandler, tokenManager)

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
