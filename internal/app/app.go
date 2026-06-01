package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os/signal"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"

	ollamaai "github.com/MatveySaduhin/easy_auth/internal/ai/ollama"
	"github.com/MatveySaduhin/easy_auth/internal/config"
	httptransport "github.com/MatveySaduhin/easy_auth/internal/http"
	"github.com/MatveySaduhin/easy_auth/internal/notification"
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

const shutdownTimeout = 10 * time.Second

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
	passwordResetRepository := postgres.NewPasswordResetRepository(db)
	rateLimiter := redisstore.NewRateLimiter(redisClient)

	passwordHasher := security.NewBcryptHasher()
	passwordResetTokenManager := security.NewPasswordResetTokenManager()
	passwordResetNotifier, err := newPasswordResetNotifier(cfg, logger)
	if err != nil {
		redisClient.Close()
		db.Close()
		return nil, err
	}

	var reportGenerator service.SecurityReportGenerator
	if cfg.AI.Enabled {
		reportGenerator = ollamaai.NewReportGenerator(cfg.AI.BaseURL, cfg.AI.Model, cfg.AI.Timeout)
	}
	jwtKeyPair, err := security.LoadOrGenerateEd25519KeyPair(
		cfg.JWT.PrivateKeyFile,
		cfg.JWT.PublicKeyFile,
	)
	if err != nil {
		redisClient.Close()
		db.Close()
		return nil, err
	}

	if jwtKeyPair.Ephemeral {
		logger.Warn("using ephemeral Ed25519 JWT signing key; access tokens will become invalid after restart")
	}

	tokenManager, err := security.NewJWTManager(
		jwtKeyPair.PrivateKey,
		jwtKeyPair.PublicKey,
		cfg.JWT.KeyID,
		cfg.JWT.Issuer,
		cfg.JWT.Audience,
		cfg.JWT.AccessTTL,
	)
	if err != nil {
		redisClient.Close()
		db.Close()
		return nil, err
	}

	authService := service.NewAuthService(
		userRepository,
		sessionRepository,
		auditRepository,
		passwordResetRepository,
		rateLimiter,
		service.RateLimitConfig{
			LoginIPMax:                    cfg.RateLimit.LoginIPMax,
			LoginIPWindow:                 cfg.RateLimit.LoginIPWindow,
			LoginEmailMax:                 cfg.RateLimit.LoginEmailMax,
			LoginEmailWindow:              cfg.RateLimit.LoginEmailWindow,
			PasswordResetIPMax:            cfg.RateLimit.PasswordResetIPMax,
			PasswordResetIPWindow:         cfg.RateLimit.PasswordResetIPWindow,
			PasswordResetEmailMax:         cfg.RateLimit.PasswordResetEmailMax,
			PasswordResetEmailWindow:      cfg.RateLimit.PasswordResetEmailWindow,
			PasswordResetCompleteIPMax:    cfg.RateLimit.PasswordResetCompleteIPMax,
			PasswordResetCompleteIPWindow: cfg.RateLimit.PasswordResetCompleteIPWindow,
			SecurityReportUserMax:         cfg.RateLimit.SecurityReportUserMax,
			SecurityReportUserWindow:      cfg.RateLimit.SecurityReportUserWindow,
		},
		passwordHasher,
		tokenManager,
		passwordResetTokenManager,
		passwordResetNotifier,
		reportGenerator,
		cfg.JWT.RefreshTTL,
		cfg.PasswordReset.TokenTTL,
	)

	authHandler := httptransport.NewAuthHandler(authService, logger)

	router := httptransport.NewRouter(logger, authHandler, tokenManager, tokenManager)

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

func newPasswordResetNotifier(cfg config.Config, logger *slog.Logger) (notification.PasswordResetNotifier, error) {
	switch cfg.PasswordReset.Notifier {
	case "log":
		if cfg.Env != "local" {
			return nil, fmt.Errorf("password reset log notifier is only allowed in local environment")
		}

		return notification.NewLogPasswordResetNotifier(logger, cfg.PasswordReset.BaseURL), nil
	case "smtp":
		return notification.NewSMTPPasswordResetNotifier(notification.SMTPPasswordResetNotifierConfig{
			Host:     cfg.PasswordReset.SMTP.Host,
			Port:     cfg.PasswordReset.SMTP.Port,
			Username: cfg.PasswordReset.SMTP.Username,
			Password: cfg.PasswordReset.SMTP.Password,
			From:     cfg.PasswordReset.SMTP.From,
			UseTLS:   cfg.PasswordReset.SMTP.UseTLS,
			BaseURL:  cfg.PasswordReset.BaseURL,
		}, logger), nil
	default:
		return nil, fmt.Errorf("unsupported password reset notifier %q", cfg.PasswordReset.Notifier)
	}
}

func (a *App) Run() error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	serverErr := make(chan error, 1)

	a.logger.Info("starting HTTP server", "addr", a.cfg.HTTP.Addr)

	go func() {
		err := a.server.ListenAndServe()
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			serverErr <- err
			return
		}

		serverErr <- nil
	}()

	select {
	case err := <-serverErr:
		a.closeResources()
		return err
	case <-ctx.Done():
	}

	a.logger.Info("shutdown started")

	shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()

	if err := a.server.Shutdown(shutdownCtx); err != nil {
		a.logger.Error("shutdown failed", "error", err)
		a.closeResources()
		return err
	}

	if err := <-serverErr; err != nil {
		a.closeResources()
		return err
	}

	a.closeResources()
	a.logger.Info("shutdown completed")

	return nil
}

func (a *App) closeResources() {
	a.db.Close()

	if err := a.redis.Close(); err != nil {
		a.logger.Error("failed to close redis client", "error", err)
	}
}
