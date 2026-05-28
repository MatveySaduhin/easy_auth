package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/MatveySaduhin/easy_auth/internal/domain"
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

func (r *AuditRepository) ListForUser(ctx context.Context, userID string, limit int) ([]domain.AuditEvent, error) {
	rows, err := r.db.Query(ctx, `
		SELECT
			event_type,
			ip_address::text,
			user_agent,
			metadata,
			created_at
		FROM audit_events
		WHERE user_id = $1
		ORDER BY created_at DESC
		LIMIT $2
	`, userID, limit)
	if err != nil {
		return nil, fmt.Errorf("list audit events for user: %w", err)
	}

	defer rows.Close()

	events := make([]domain.AuditEvent, 0)
	for rows.Next() {
		event, err := scanAuditEvent(rows)
		if err != nil {
			return nil, err
		}

		events = append(events, event)
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate audit events: %w", err)
	}

	return events, nil
}

func (r *AuditRepository) ListRecentForUser(ctx context.Context, userID string, since time.Time, limit int) ([]domain.AuditEvent, error) {
	rows, err := r.db.Query(ctx, `
		SELECT
			event_type,
			ip_address::text,
			user_agent,
			metadata,
			created_at
		FROM audit_events
		WHERE user_id = $1
		AND created_at >= $2
		ORDER BY created_at DESC
		LIMIT $3
	`, userID, since, limit)
	if err != nil {
		return nil, fmt.Errorf("list recent audit events for user: %w", err)
	}

	defer rows.Close()

	events := make([]domain.AuditEvent, 0)
	for rows.Next() {
		event, err := scanAuditEvent(rows)
		if err != nil {
			return nil, err
		}

		events = append(events, event)
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate recent audit events: %w", err)
	}

	return events, nil
}

type auditEventScanner interface {
	Scan(dest ...any) error
}

func scanAuditEvent(scanner auditEventScanner) (domain.AuditEvent, error) {
	var event domain.AuditEvent
	var ipAddress sql.NullString
	var userAgent sql.NullString
	var metadataBytes []byte

	err := scanner.Scan(
		&event.Type,
		&ipAddress,
		&userAgent,
		&metadataBytes,
		&event.CreatedAt,
	)
	if err != nil {
		return domain.AuditEvent{}, fmt.Errorf("scan audit event: %w", err)
	}

	if ipAddress.Valid {
		event.IPAddress = &ipAddress.String
	}

	if userAgent.Valid {
		event.UserAgent = &userAgent.String
	}

	if err := json.Unmarshal(metadataBytes, &event.Metadata); err != nil {
		return domain.AuditEvent{}, fmt.Errorf("unmarshal audit event metadata: %w", err)
	}

	return event, nil
}
