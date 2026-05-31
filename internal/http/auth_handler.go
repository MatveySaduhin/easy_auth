package httptransport

import (
	"encoding/json"
	"errors"
	"log/slog"
	"math"
	"net"
	"net/http"
	"strconv"
	"time"

	"github.com/google/uuid"

	"github.com/MatveySaduhin/easy_auth/internal/repository"
	"github.com/MatveySaduhin/easy_auth/internal/service"
)

type AuthHandler struct {
	auth   *service.AuthService
	logger *slog.Logger
}

func NewAuthHandler(auth *service.AuthService, logger *slog.Logger) *AuthHandler {
	return &AuthHandler{
		auth:   auth,
		logger: logger,
	}
}

type registerRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}

type registerResponse struct {
	UserID string `json:"user_id"`
	Email  string `json:"email"`
}

type loginRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}

type refreshRequest struct {
	RefreshToken string `json:"refresh_token"`
}

type logoutRequest struct {
	RefreshToken string `json:"refresh_token"`
}

type forgotPasswordRequest struct {
	Email string `json:"email"`
}

type forgotPasswordResponse struct {
	Message string `json:"message"`
}

type resetPasswordRequest struct {
	Token                   string `json:"token"`
	NewPassword             string `json:"new_password"`
	NewPasswordConfirmation string `json:"new_password_confirmation"`
}

type loginResponse struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int64  `json:"expires_in"`
	SessionID    string `json:"session_id"`
}

type meResponse struct {
	UserID    string `json:"user_id"`
	SessionID string `json:"session_id"`
}

type sessionsResponse struct {
	Sessions []sessionResponse `json:"sessions"`
}

type securityEventsResponse struct {
	Events []securityEventResponse `json:"events"`
}

type securitySummaryResponse struct {
	Score              int                      `json:"score"`
	RiskLevel          string                   `json:"risk_level"`
	Lookback           string                   `json:"lookback"`
	GeneratedAt        time.Time                `json:"generated_at"`
	AnalyzedEventCount int                      `json:"analyzed_event_count"`
	EventsTruncated    bool                     `json:"events_truncated"`
	Signals            []securitySignalResponse `json:"signals"`
}

type securityReportResponse struct {
	Summary securitySummaryResponse `json:"summary"`
	Report  securityReportBody      `json:"report"`
}

type securityReportBody struct {
	Overview           string   `json:"overview"`
	Explanation        string   `json:"explanation"`
	RecommendedActions []string `json:"recommended_actions"`
}

type sessionResponse struct {
	ID         string     `json:"id"`
	IPAddress  *string    `json:"ip_address"`
	UserAgent  *string    `json:"user_agent"`
	CreatedAt  time.Time  `json:"created_at"`
	LastUsedAt *time.Time `json:"last_used_at"`
	ExpiresAt  time.Time  `json:"expires_at"`
	IsCurrent  bool       `json:"is_current"`
}

type securityEventResponse struct {
	Type      string         `json:"type"`
	IPAddress *string        `json:"ip_address"`
	UserAgent *string        `json:"user_agent"`
	Metadata  map[string]any `json:"metadata"`
	CreatedAt time.Time      `json:"created_at"`
}

type securitySignalResponse struct {
	Code        string         `json:"code"`
	Severity    string         `json:"severity"`
	Weight      int            `json:"weight"`
	Description string         `json:"description"`
	Evidence    map[string]any `json:"evidence"`
}

func (h *AuthHandler) Register(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)

	var req registerRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "Invalid JSON body")
		return
	}

	user, err := h.auth.Register(r.Context(), service.RegisterInput{
		Email:    req.Email,
		Password: req.Password,
	})

	if err != nil {
		switch {
		case errors.Is(err, service.ErrInvalidEmail):
			writeError(w, http.StatusBadRequest, "invalid_email", "Invalid email")
		case errors.Is(err, service.ErrWeakPassword):
			writeError(w, http.StatusBadRequest, "weak_password", "Password must contain at least 8 characters")
		case errors.Is(err, repository.ErrEmailAlreadyExists):
			writeError(w, http.StatusConflict, "email_already_exists", "Email already exists")
		default:
			h.logger.Error("failed to register user", "error", err)
			writeError(w, http.StatusInternalServerError, "internal_error", "Internal server error")
		}

		return
	}

	writeJSON(w, http.StatusCreated, registerResponse{
		UserID: user.ID,
		Email:  user.Email,
	})
}

func (h *AuthHandler) Login(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)

	var req loginRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "Invalid JSON body")
		return
	}

	result, err := h.auth.Login(r.Context(), service.LoginInput{
		Email:     req.Email,
		Password:  req.Password,
		IPAddress: clientIP(r),
		UserAgent: r.UserAgent(),
	})

	if err != nil {
		var rateLimitErr service.RateLimitError
		switch {
		case errors.As(err, &rateLimitErr):
			writeRateLimitError(w, rateLimitErr, "Too many login attempts. Try again later.")
		case errors.Is(err, service.ErrInvalidCredentials):
			writeError(w, http.StatusUnauthorized, "invalid_credentials", "Invalid email or password")
		default:
			h.logger.Error("failed to login user", "error", err)
			writeError(w, http.StatusInternalServerError, "internal_error", "Internal server error")
		}

		return
	}

	expiresIn := int64(time.Until(result.AccessExpiresAt).Seconds())
	if expiresIn < 0 {
		expiresIn = 0
	}

	writeJSON(w, http.StatusOK, loginResponse{
		AccessToken:  result.AccessToken,
		RefreshToken: result.RefreshToken,
		TokenType:    "Bearer",
		ExpiresIn:    expiresIn,
		SessionID:    result.SessionID,
	})
}

func (h *AuthHandler) ForgotPassword(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)

	var req forgotPasswordRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "Invalid JSON body")
		return
	}

	err := h.auth.ForgotPassword(r.Context(), service.ForgotPasswordInput{
		Email:     req.Email,
		IPAddress: clientIP(r),
		UserAgent: r.UserAgent(),
	})
	if err != nil {
		var rateLimitErr service.RateLimitError
		switch {
		case errors.As(err, &rateLimitErr):
			writeRateLimitError(w, rateLimitErr, "Too many requests. Try again later.")
		case errors.Is(err, service.ErrInvalidEmail):
			writeError(w, http.StatusBadRequest, "invalid_email", "Invalid email")
		default:
			h.logger.Error("failed to request password reset", "error", err)
			writeError(w, http.StatusInternalServerError, "internal_error", "Internal server error")
		}

		return
	}

	writeJSON(w, http.StatusAccepted, forgotPasswordResponse{
		Message: "If an account with that email exists, password reset instructions will be sent.",
	})
}

func (h *AuthHandler) ResetPassword(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)

	var req resetPasswordRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "Invalid JSON body")
		return
	}

	err := h.auth.ResetPassword(r.Context(), service.ResetPasswordInput{
		Token:                   req.Token,
		NewPassword:             req.NewPassword,
		NewPasswordConfirmation: req.NewPasswordConfirmation,
		IPAddress:               clientIP(r),
		UserAgent:               r.UserAgent(),
	})
	if err != nil {
		var rateLimitErr service.RateLimitError
		switch {
		case errors.As(err, &rateLimitErr):
			writeRateLimitError(w, rateLimitErr, "Too many requests. Try again later.")
		case errors.Is(err, service.ErrInvalidPasswordResetToken):
			writeInvalidResetTokenError(w)
		case errors.Is(err, service.ErrPasswordMismatch):
			writeError(w, http.StatusBadRequest, "password_mismatch", "Passwords do not match")
		case errors.Is(err, service.ErrWeakPassword):
			writeError(w, http.StatusBadRequest, "weak_password", "Password must contain at least 8 characters")
		default:
			h.logger.Error("failed to reset password", "error", err)
			writeError(w, http.StatusInternalServerError, "internal_error", "Internal server error")
		}

		return
	}

	w.WriteHeader(http.StatusNoContent)
}

func (h *AuthHandler) Refresh(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)

	var req refreshRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "Invalid JSON body")
		return
	}

	result, err := h.auth.Refresh(r.Context(), service.RefreshInput{
		RefreshToken: req.RefreshToken,
		IPAddress:    clientIP(r),
		UserAgent:    r.UserAgent(),
	})

	if err != nil {
		switch {
		case errors.Is(err, service.ErrInvalidRefreshToken):
			writeError(w, http.StatusUnauthorized, "invalid_refresh_token", "Invalid refresh token")
		default:
			h.logger.Error("failed to refresh token pair", "error", err)
			writeError(w, http.StatusInternalServerError, "internal_error", "Internal server error")
		}

		return
	}

	expiresIn := int64(time.Until(result.AccessExpiresAt).Seconds())
	if expiresIn < 0 {
		expiresIn = 0
	}

	writeJSON(w, http.StatusOK, loginResponse{
		AccessToken:  result.AccessToken,
		RefreshToken: result.RefreshToken,
		TokenType:    "Bearer",
		ExpiresIn:    expiresIn,
		SessionID:    result.SessionID,
	})
}

func (h *AuthHandler) Logout(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)

	var req logoutRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "Invalid JSON body")
		return
	}

	err := h.auth.Logout(r.Context(), service.LogoutInput{
		RefreshToken: req.RefreshToken,
		IPAddress:    clientIP(r),
		UserAgent:    r.UserAgent(),
	})

	if err != nil {
		switch {
		case errors.Is(err, service.ErrRefreshTokenRequired):
			writeError(w, http.StatusBadRequest, "refresh_token_required", "Refresh token is required")
		default:
			h.logger.Error("failed to logout user", "error", err)
			writeError(w, http.StatusInternalServerError, "internal_error", "Internal server error")
		}

		return
	}

	w.WriteHeader(http.StatusNoContent)
}

func (h *AuthHandler) Me(w http.ResponseWriter, r *http.Request) {
	userID, ok := authenticatedUserID(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized", "Missing or invalid access token")
		return
	}

	sessionID, ok := authenticatedSessionID(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized", "Missing or invalid access token")
		return
	}

	writeJSON(w, http.StatusOK, meResponse{
		UserID:    userID,
		SessionID: sessionID,
	})
}

func (h *AuthHandler) ListSessions(w http.ResponseWriter, r *http.Request) {
	userID, sessionID, ok := authenticatedIdentity(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized", "Missing or invalid access token")
		return
	}

	sessions, err := h.auth.ListSessions(r.Context(), service.ListSessionsInput{
		UserID:           userID,
		CurrentSessionID: sessionID,
	})
	if err != nil {
		h.logger.Error("failed to list sessions", "error", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "Internal server error")
		return
	}

	response := sessionsResponse{
		Sessions: make([]sessionResponse, 0, len(sessions)),
	}
	for _, session := range sessions {
		response.Sessions = append(response.Sessions, sessionResponse{
			ID:         session.ID,
			IPAddress:  session.IPAddress,
			UserAgent:  session.UserAgent,
			CreatedAt:  session.CreatedAt,
			LastUsedAt: session.LastUsedAt,
			ExpiresAt:  session.ExpiresAt,
			IsCurrent:  session.IsCurrent,
		})
	}

	writeJSON(w, http.StatusOK, response)
}

func (h *AuthHandler) RevokeSession(w http.ResponseWriter, r *http.Request) {
	userID, _, ok := authenticatedIdentity(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized", "Missing or invalid access token")
		return
	}

	sessionID := r.PathValue("session_id")
	if !isValidUUID(sessionID) {
		writeError(w, http.StatusBadRequest, "invalid_session_id", "Invalid session ID")
		return
	}

	err := h.auth.RevokeSession(r.Context(), service.RevokeSessionInput{
		UserID:    userID,
		SessionID: sessionID,
		IPAddress: clientIP(r),
		UserAgent: r.UserAgent(),
	})
	if err != nil {
		h.logger.Error("failed to revoke session", "error", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "Internal server error")
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

func (h *AuthHandler) LogoutAll(w http.ResponseWriter, r *http.Request) {
	userID, _, ok := authenticatedIdentity(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized", "Missing or invalid access token")
		return
	}

	err := h.auth.LogoutAll(r.Context(), service.LogoutAllInput{
		UserID:    userID,
		IPAddress: clientIP(r),
		UserAgent: r.UserAgent(),
	})
	if err != nil {
		h.logger.Error("failed to logout all sessions", "error", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "Internal server error")
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

func (h *AuthHandler) SecurityEvents(w http.ResponseWriter, r *http.Request) {
	userID, ok := authenticatedUserID(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized", "Missing or invalid access token")
		return
	}

	limit, ok := parseSecurityEventsLimit(r)
	if !ok {
		writeInvalidLimitError(w)
		return
	}

	events, err := h.auth.ListSecurityEvents(r.Context(), service.ListSecurityEventsInput{
		UserID: userID,
		Limit:  limit,
	})
	if err != nil {
		h.logger.Error("failed to list security events", "error", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "Internal server error")
		return
	}

	response := securityEventsResponse{
		Events: make([]securityEventResponse, 0, len(events)),
	}
	for _, event := range events {
		response.Events = append(response.Events, securityEventResponse{
			Type:      event.Type,
			IPAddress: event.IPAddress,
			UserAgent: event.UserAgent,
			Metadata:  event.Metadata,
			CreatedAt: event.CreatedAt.UTC(),
		})
	}

	writeJSON(w, http.StatusOK, response)
}

func (h *AuthHandler) SecuritySummary(w http.ResponseWriter, r *http.Request) {
	userID, ok := authenticatedUserID(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized", "Missing or invalid access token")
		return
	}

	summary, err := h.auth.ListSecuritySummary(r.Context(), service.ListSecuritySummaryInput{
		UserID: userID,
	})
	if err != nil {
		h.logger.Error("failed to calculate security summary", "error", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "Internal server error")
		return
	}

	writeJSON(w, http.StatusOK, toSecuritySummaryResponse(summary))
}

func (h *AuthHandler) SecurityReport(w http.ResponseWriter, r *http.Request) {
	userID, ok := authenticatedUserID(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized", "Missing or invalid access token")
		return
	}

	summary, report, err := h.auth.GenerateSecurityReport(r.Context(), service.ListSecuritySummaryInput{
		UserID: userID,
	})
	if err != nil {
		var rateLimitErr service.RateLimitError
		switch {
		case errors.As(err, &rateLimitErr):
			writeRateLimitError(w, rateLimitErr, "Too many requests. Try again later.")
			return
		case errors.Is(err, service.ErrAIUnavailable):
			h.logger.Error("failed to generate AI security report", "error", err)
			writeAIUnavailableError(w)
			return
		default:
			h.logger.Error("failed to calculate security summary for report", "error", err)
			writeError(w, http.StatusInternalServerError, "internal_error", "Internal server error")
			return
		}
	}

	if report.RecommendedActions == nil {
		report.RecommendedActions = []string{}
	}

	writeJSON(w, http.StatusOK, securityReportResponse{
		Summary: toSecuritySummaryResponse(summary),
		Report: securityReportBody{
			Overview:           report.Overview,
			Explanation:        report.Explanation,
			RecommendedActions: report.RecommendedActions,
		},
	})
}

func toSecuritySummaryResponse(summary service.SecuritySummary) securitySummaryResponse {
	response := securitySummaryResponse{
		Score:              summary.Score,
		RiskLevel:          summary.RiskLevel,
		Lookback:           summary.Lookback,
		GeneratedAt:        summary.GeneratedAt.UTC(),
		AnalyzedEventCount: summary.AnalyzedEventCount,
		EventsTruncated:    summary.EventsTruncated,
		Signals:            make([]securitySignalResponse, 0, len(summary.Signals)),
	}
	for _, signal := range summary.Signals {
		response.Signals = append(response.Signals, securitySignalResponse{
			Code:        signal.Code,
			Severity:    signal.Severity,
			Weight:      signal.Weight,
			Description: signal.Description,
			Evidence:    signal.Evidence,
		})
	}

	return response
}

func authenticatedIdentity(r *http.Request) (string, string, bool) {
	userID, ok := authenticatedUserID(r.Context())
	if !ok {
		return "", "", false
	}

	sessionID, ok := authenticatedSessionID(r.Context())
	if !ok {
		return "", "", false
	}

	return userID, sessionID, true
}

func parseSecurityEventsLimit(r *http.Request) (int, bool) {
	value := r.URL.Query().Get("limit")
	if value == "" {
		return 20, true
	}

	limit, err := strconv.Atoi(value)
	if err != nil {
		return 0, false
	}

	if limit < 1 || limit > 100 {
		return 0, false
	}

	return limit, true
}

func isValidUUID(value string) bool {
	_, err := uuid.Parse(value)
	return err == nil
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil {
		return host
	}

	return r.RemoteAddr
}

func writeError(w http.ResponseWriter, statusCode int, code string, message string) {
	writeJSON(w, statusCode, map[string]string{
		"error":   code,
		"message": message,
	})
}

func writeRateLimitError(w http.ResponseWriter, err service.RateLimitError, message string) {
	retryAfter := int64(math.Ceil(err.RetryAfter.Seconds()))
	if retryAfter < 1 {
		retryAfter = 1
	}

	w.Header().Set("Retry-After", strconv.FormatInt(retryAfter, 10))
	writeError(w, http.StatusTooManyRequests, "rate_limit_exceeded", message)
}

func writeInvalidResetTokenError(w http.ResponseWriter) {
	writeError(w, http.StatusBadRequest, "invalid_reset_token", "Invalid or expired password reset token")
}

func writeInvalidLimitError(w http.ResponseWriter) {
	writeError(w, http.StatusBadRequest, "invalid_limit", "Limit must be an integer between 1 and 100")
}

func writeAIUnavailableError(w http.ResponseWriter) {
	writeError(w, http.StatusServiceUnavailable, "ai_unavailable", "AI security reporting is unavailable")
}
