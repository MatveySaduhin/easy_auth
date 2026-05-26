package postgres

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/MatveySaduhin/easy_auth/internal/domain"
	"github.com/MatveySaduhin/easy_auth/internal/repository"
)

type SessionRepository struct {
	db *pgxpool.Pool
}

func NewSessionRepository(db *pgxpool.Pool) *SessionRepository {
	return &SessionRepository{
		db: db,
	}
}

func (r *SessionRepository) CreateForLogin(
	ctx context.Context,
	input repository.CreateSessionInput,
) (domain.Session, error) {
	tx, err := r.db.Begin(ctx)
	if err != nil {
		return domain.Session{}, fmt.Errorf("begin session transaction: %w", err)
	}

	defer tx.Rollback(ctx)

	var session domain.Session

	err = tx.QueryRow(ctx, `
		INSERT INTO sessions (
			user_id,
			refresh_token_hash,
			ip_address,
			user_agent,
			expires_at
		)
		VALUES (
			$1,
			$2,
			NULLIF($3::text, '')::inet,
			NULLIF($4::text, ''),
			$5
		)
		RETURNING id::text, user_id::text, expires_at, created_at
	`,
		input.UserID,
		input.RefreshTokenHash,
		input.IPAddress,
		input.UserAgent,
		input.ExpiresAt,
	).Scan(
		&session.ID,
		&session.UserID,
		&session.ExpiresAt,
		&session.CreatedAt,
	)

	if err != nil {
		return domain.Session{}, fmt.Errorf("insert session: %w", err)
	}

	_, err = tx.Exec(ctx, `
		INSERT INTO audit_events (
			user_id,
			event_type,
			ip_address,
			user_agent,
			metadata
		)
		VALUES (
			$1,
			'user.login_success',
			NULLIF($2::text, '')::inet,
			NULLIF($3::text, ''),
			'{}'::jsonb
		)
	`,
		input.UserID,
		input.IPAddress,
		input.UserAgent,
	)

	if err != nil {
		return domain.Session{}, fmt.Errorf("insert login audit event: %w", err)
	}

	if err := tx.Commit(ctx); err != nil {
		return domain.Session{}, fmt.Errorf("commit session transaction: %w", err)
	}

	return session, nil
}
