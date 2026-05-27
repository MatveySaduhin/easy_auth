package postgres

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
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

func (r *SessionRepository) RotateRefreshToken(
	ctx context.Context,
	input repository.RotateRefreshTokenInput,
) (domain.Session, error) {
	tx, err := r.db.Begin(ctx)
	if err != nil {
		return domain.Session{}, fmt.Errorf("begin refresh transaction: %w", err)
	}

	defer tx.Rollback(ctx)

	var session domain.Session

	err = tx.QueryRow(ctx, `
		UPDATE sessions
		SET
			refresh_token_hash = $2,
			last_used_at = now()
		WHERE refresh_token_hash = $1
		  AND revoked_at IS NULL
		  AND expires_at > now()
		RETURNING id::text, user_id::text, expires_at, created_at
	`,
		input.CurrentTokenHash,
		input.NewTokenHash,
	).Scan(
		&session.ID,
		&session.UserID,
		&session.ExpiresAt,
		&session.CreatedAt,
	)

	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return domain.Session{}, repository.ErrRefreshSessionUnavailable
		}

		return domain.Session{}, fmt.Errorf("rotate refresh token: %w", err)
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
			'refresh_token.rotated',
			NULLIF($2::text, '')::inet,
			NULLIF($3::text, ''),
			'{}'::jsonb
		)
	`,
		session.UserID,
		input.IPAddress,
		input.UserAgent,
	)

	if err != nil {
		return domain.Session{}, fmt.Errorf("insert refresh audit event: %w", err)
	}

	if err := tx.Commit(ctx); err != nil {
		return domain.Session{}, fmt.Errorf("commit refresh transaction: %w", err)
	}

	return session, nil
}

func (r *SessionRepository) RevokeByRefreshToken(
	ctx context.Context,
	input repository.RevokeSessionInput,
) error {
	tx, err := r.db.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin logout transaction: %w", err)
	}

	defer tx.Rollback(ctx)

	var userID string

	err = tx.QueryRow(ctx, `
		UPDATE sessions
		SET revoked_at = now()
		WHERE refresh_token_hash = $1
		  AND revoked_at IS NULL
		RETURNING user_id::text
	`,
		input.RefreshTokenHash,
	).Scan(&userID)

	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}

		return fmt.Errorf("revoke session: %w", err)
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
			'user.logout',
			NULLIF($2::text, '')::inet,
			NULLIF($3::text, ''),
			'{}'::jsonb
		)
	`,
		userID,
		input.IPAddress,
		input.UserAgent,
	)

	if err != nil {
		return fmt.Errorf("insert logout audit event: %w", err)
	}

	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit logout transaction: %w", err)
	}

	return nil
}
