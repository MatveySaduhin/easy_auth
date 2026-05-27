package httptransport

import (
	"context"
	"net/http"
	"strings"

	"github.com/MatveySaduhin/easy_auth/internal/security"
)

type AccessTokenValidator interface {
	ParseAccessToken(token string) (security.AccessClaims, error)
}

type authContextKey string

const (
	userIDContextKey    authContextKey = "user_id"
	sessionIDContextKey authContextKey = "session_id"
)

func authenticate(validator AccessTokenValidator, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		authHeader := r.Header.Get("Authorization")
		parts := strings.Fields(authHeader)
		if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
			writeError(w, http.StatusUnauthorized, "unauthorized", "Missing or invalid access token")
			return
		}

		claims, err := validator.ParseAccessToken(parts[1])
		if err != nil {
			writeError(w, http.StatusUnauthorized, "unauthorized", "Missing or invalid access token")
			return
		}

		ctx := context.WithValue(r.Context(), userIDContextKey, claims.Subject)
		ctx = context.WithValue(ctx, sessionIDContextKey, claims.SessionID)

		next(w, r.WithContext(ctx))
	}
}

func authenticatedUserID(ctx context.Context) (string, bool) {
	userID, ok := ctx.Value(userIDContextKey).(string)
	return userID, ok && userID != ""
}

func authenticatedSessionID(ctx context.Context) (string, bool) {
	sessionID, ok := ctx.Value(sessionIDContextKey).(string)
	return sessionID, ok && sessionID != ""
}
