package notification

import (
	"context"
	"log/slog"
	"net/url"
)

type LogPasswordResetNotifier struct {
	logger  *slog.Logger
	baseURL string
}

func NewLogPasswordResetNotifier(logger *slog.Logger, baseURL string) *LogPasswordResetNotifier {
	return &LogPasswordResetNotifier{
		logger:  logger,
		baseURL: baseURL,
	}
}

func (n *LogPasswordResetNotifier) NotifyPasswordReset(_ context.Context, _ string, token string) {
	resetURL := n.baseURL + "?token=" + url.QueryEscape(token)
	if parsed, err := url.Parse(n.baseURL); err == nil {
		query := parsed.Query()
		query.Set("token", token)
		parsed.RawQuery = query.Encode()
		resetURL = parsed.String()
	}

	n.logger.Info("local password reset link", "reset_url", resetURL)
}
