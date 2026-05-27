package app

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"

	"github.com/MatveySaduhin/easy_auth/internal/config"
	httptransport "github.com/MatveySaduhin/easy_auth/internal/http"
	"github.com/MatveySaduhin/easy_auth/internal/security"
	"github.com/MatveySaduhin/easy_auth/internal/service"
	"github.com/MatveySaduhin/easy_auth/internal/storage/postgres"
	redisstore "github.com/MatveySaduhin/easy_auth/internal/storage/redis"
)

type App struct {
	cfg    config.Config
	logger *slog.Logger
	server *http.Server
	db     *pgxpool.Pool
	redis  *redis.Client
}

func New(cfg config.Config, logger *slog.Logger) (*App, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	db, err := postgres.NewPool(ctx, cfg.Postgres.DSN)
	if err != nil {
		return nil, err
	}

	logger.Info("connected to postgres")

	redisClient, err := redisstore.NewClient(ctx, cfg.Redis)
	if err != nil {
		db.Close()
		return nil, err
	}

	logger.Info("connected to redis")

	userRepository := postgres.NewUserRepository(db)
	sessionRepository := postgres.NewSessionRepository(db)
	auditRepository := postgres.NewAuditRepository(db)
	loginRateLimiter := redisstore.NewLoginRateLimiter(redisClient)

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
		loginRateLimiter,
		service.LoginRateLimitConfig{
			IPMax:       cfg.RateLimit.LoginIPMax,
			IPWindow:    cfg.RateLimit.LoginIPWindow,
			EmailMax:    cfg.RateLimit.LoginEmailMax,
			EmailWindow: cfg.RateLimit.LoginEmailWindow,
		},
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
		redis:  redisClient,
	}, nil
}

func (a *App) Run() error {
	defer a.db.Close()
	defer a.redis.Close()

	a.logger.Info("starting HTTP server", "addr", a.cfg.HTTP.Addr)

	err := a.server.ListenAndServe()
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}

	return nil
}
