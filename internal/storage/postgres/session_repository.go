package postgres

import (
	"context"
	"database/sql"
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

func (r *SessionRepository) ListActiveForUser(ctx context.Context, userID string) ([]domain.Session, error) {
	rows, err := r.db.Query(ctx, `
		SELECT
			id::text,
			user_id::text,
			ip_address::text,
			user_agent,
			expires_at,
			created_at,
			last_used_at
		FROM sessions
		WHERE user_id = $1
		  AND revoked_at IS NULL
		  AND expires_at > now()
		ORDER BY created_at DESC
	`, userID)
	if err != nil {
		return nil, fmt.Errorf("list active sessions: %w", err)
	}
	defer rows.Close()

	sessions := make([]domain.Session, 0)
	for rows.Next() {
		var session domain.Session
		var ipAddress sql.NullString
		var userAgent sql.NullString
		var lastUsedAt sql.NullTime

		if err := rows.Scan(
			&session.ID,
			&session.UserID,
			&ipAddress,
			&userAgent,
			&session.ExpiresAt,
			&session.CreatedAt,
			&lastUsedAt,
		); err != nil {
			return nil, fmt.Errorf("scan active session: %w", err)
		}

		if ipAddress.Valid {
			session.IPAddress = &ipAddress.String
		}

		if userAgent.Valid {
			session.UserAgent = &userAgent.String
		}

		if lastUsedAt.Valid {
			session.LastUsedAt = &lastUsedAt.Time
		}

		sessions = append(sessions, session)
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate active sessions: %w", err)
	}

	return sessions, nil
}

func (r *SessionRepository) RevokeOwnedSession(
	ctx context.Context,
	input repository.RevokeUserSessionInput,
) (bool, error) {
	tx, err := r.db.Begin(ctx)
	if err != nil {
		return false, fmt.Errorf("begin revoke owned session transaction: %w", err)
	}

	defer tx.Rollback(ctx)

	var userID string

	err = tx.QueryRow(ctx, `
		UPDATE sessions
		SET revoked_at = now()
		WHERE id = $1
		  AND user_id = $2
		  AND revoked_at IS NULL
		  AND expires_at > now()
		RETURNING user_id::text
	`,
		input.SessionID,
		input.UserID,
	).Scan(&userID)

	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			if err := tx.Commit(ctx); err != nil {
				return false, fmt.Errorf("commit unchanged revoke owned session transaction: %w", err)
			}

			return false, nil
		}

		return false, fmt.Errorf("revoke owned session: %w", err)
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
			'session.revoked_by_user',
			NULLIF($2::text, '')::inet,
			NULLIF($3::text, ''),
			jsonb_build_object('session_id', $4::text)
		)
	`,
		userID,
		input.IPAddress,
		input.UserAgent,
		input.SessionID,
	)

	if err != nil {
		return false, fmt.Errorf("insert session revoked audit event: %w", err)
	}

	if err := tx.Commit(ctx); err != nil {
		return false, fmt.Errorf("commit revoke owned session transaction: %w", err)
	}

	return true, nil
}

func (r *SessionRepository) RevokeAllForUser(
	ctx context.Context,
	input repository.RevokeAllUserSessionsInput,
) (int64, error) {
	tx, err := r.db.Begin(ctx)
	if err != nil {
		return 0, fmt.Errorf("begin logout all transaction: %w", err)
	}

	defer tx.Rollback(ctx)

	var revokedCount int64

	err = tx.QueryRow(ctx, `
		WITH revoked AS (
			UPDATE sessions
			SET revoked_at = now()
			WHERE user_id = $1
			  AND revoked_at IS NULL
			  AND expires_at > now()
			RETURNING id
		)
		SELECT count(*)::bigint FROM revoked
	`,
		input.UserID,
	).Scan(&revokedCount)

	if err != nil {
		return 0, fmt.Errorf("revoke all user sessions: %w", err)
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
			'user.logout_all',
			NULLIF($2::text, '')::inet,
			NULLIF($3::text, ''),
			jsonb_build_object('revoked_session_count', $4::bigint)
		)
	`,
		input.UserID,
		input.IPAddress,
		input.UserAgent,
		revokedCount,
	)

	if err != nil {
		return 0, fmt.Errorf("insert logout all audit event: %w", err)
	}

	if err := tx.Commit(ctx); err != nil {
		return 0, fmt.Errorf("commit logout all transaction: %w", err)
	}

	return revokedCount, nil
}
