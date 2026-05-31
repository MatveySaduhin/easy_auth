package httptransport

import (
	"encoding/json"
	"log/slog"
	"net/http"

	"github.com/MatveySaduhin/easy_auth/internal/security"
)

type JWKSProvider interface {
	PublicJWKS() security.JWKS
}

func NewRouter(logger *slog.Logger, authHandler *AuthHandler, tokenValidator AccessTokenValidator, jwksProvider JWKSProvider) http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /health", healthHandler)
	mux.HandleFunc("GET /.well-known/jwks.json", jwksHandler(jwksProvider))
	mux.HandleFunc("POST /api/v1/auth/register", authHandler.Register)
	mux.HandleFunc("POST /api/v1/auth/login", authHandler.Login)
	mux.HandleFunc("POST /api/v1/auth/password/forgot", authHandler.ForgotPassword)
	mux.HandleFunc("POST /api/v1/auth/password/reset", authHandler.ResetPassword)
	mux.HandleFunc("POST /api/v1/auth/refresh", authHandler.Refresh)
	mux.HandleFunc("POST /api/v1/auth/logout", authHandler.Logout)
	mux.HandleFunc("GET /api/v1/auth/me", authenticate(tokenValidator, authHandler.Me))
	mux.HandleFunc("GET /api/v1/auth/sessions", authenticate(tokenValidator, authHandler.ListSessions))
	mux.HandleFunc("DELETE /api/v1/auth/sessions/{session_id}", authenticate(tokenValidator, authHandler.RevokeSession))
	mux.HandleFunc("POST /api/v1/auth/logout-all", authenticate(tokenValidator, authHandler.LogoutAll))
	mux.HandleFunc("GET /api/v1/auth/security-events", authenticate(tokenValidator, authHandler.SecurityEvents))
	mux.HandleFunc("GET /api/v1/auth/security-summary", authenticate(tokenValidator, authHandler.SecuritySummary))
	mux.HandleFunc("POST /api/v1/auth/security-report", authenticate(tokenValidator, authHandler.SecurityReport))

	return loggingMiddleware(logger, mux)
}

func healthHandler(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{
		"status": "ok",
	})
}

func jwksHandler(provider JWKSProvider) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, provider.PublicJWKS())
	}
}

func writeJSON(w http.ResponseWriter, statusCode int, data any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(statusCode)

	if err := json.NewEncoder(w).Encode(data); err != nil {
		http.Error(w, "failed to encode response", http.StatusInternalServerError)
	}
}

func loggingMiddleware(logger *slog.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/health" {
			logger.Info("incoming request",
				"method", r.Method,
				"path", r.URL.Path,
				"remote_addr", r.RemoteAddr,
				"user_agent", r.UserAgent(),
			)
		}

		next.ServeHTTP(w, r)
	})
}
