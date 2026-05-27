package postgres

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/MatveySaduhin/easy_auth/internal/repository"
)

type AuditRepository struct {
	db *pgxpool.Pool
}

func NewAuditRepository(db *pgxpool.Pool) *AuditRepository {
	return &AuditRepository{
		db: db,
	}
}

func (r *AuditRepository) RecordLoginFailed(
	ctx context.Context,
	input repository.LoginFailedAuditInput,
) error {
	metadata, err := json.Marshal(input.Metadata)
	if err != nil {
		return fmt.Errorf("marshal login failed audit metadata: %w", err)
	}

	_, err = r.db.Exec(ctx, `
		INSERT INTO audit_events (
			user_id,
			event_type,
			ip_address,
			user_agent,
			metadata
		)
		VALUES (
			$1,
			'user.login_failed',
			NULLIF($2::text, '')::inet,
			NULLIF($3::text, ''),
			$4
		)
	`,
		input.UserID,
		input.IPAddress,
		input.UserAgent,
		metadata,
	)

	if err != nil {
		return fmt.Errorf("insert login failed audit event: %w", err)
	}

	return nil
}
