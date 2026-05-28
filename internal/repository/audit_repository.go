package repository

import (
	"context"
	"time"

	"github.com/MatveySaduhin/easy_auth/internal/domain"
)

type LoginFailedAuditInput struct {
	UserID    *string
	IPAddress string
	UserAgent string
	Metadata  map[string]string
}

type AuditRepository interface {
	RecordLoginFailed(ctx context.Context, input LoginFailedAuditInput) error
	ListForUser(ctx context.Context, userID string, limit int) ([]domain.AuditEvent, error)
	ListRecentForUser(ctx context.Context, userID string, since time.Time, limit int) ([]domain.AuditEvent, error)
}
