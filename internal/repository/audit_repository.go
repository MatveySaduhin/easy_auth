package repository

import "context"

type LoginFailedAuditInput struct {
	UserID    *string
	IPAddress string
	UserAgent string
	Metadata  map[string]string
}

type AuditRepository interface {
	RecordLoginFailed(ctx context.Context, input LoginFailedAuditInput) error
}
