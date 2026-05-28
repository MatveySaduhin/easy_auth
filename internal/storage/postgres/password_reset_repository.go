package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/MatveySaduhin/easy_auth/internal/domain"
	"github.com/MatveySaduhin/easy_auth/internal/repository"
)

type PasswordResetRepository struct {
	db *pgxpool.Pool
}

func NewPasswordResetRepository(db *pgxpool.Pool) *PasswordResetRepository {
	return &PasswordResetRepository{
		db: db,
	}
}

func (r *PasswordResetRepository) CreateRequest(
	ctx context.Context,
	input repository.CreatePasswordResetTokenInput,
) (domain.PasswordResetToken, error) {
	tx, err := r.db.Begin(ctx)
	if err != nil {
		return domain.PasswordResetToken{}, fmt.Errorf("begin transaction: %w", err)
	}

	defer tx.Rollback(ctx)

	_, err = tx.Exec(ctx, `
		UPDATE password_reset_tokens
		SET invalidated_at = now()
		WHERE user_id = $1
		AND used_at IS NULL
		AND invalidated_at IS NULL
		AND expires_at > now()
	`, input.UserID)
	if err != nil {
		return domain.PasswordResetToken{}, fmt.Errorf("invalidate active password reset tokens: %w", err)
	}

	var token domain.PasswordResetToken
	err = tx.QueryRow(ctx, `
		INSERT INTO password_reset_tokens (
			user_id,
			token_hash,
			expires_at,
			requested_ip,
			requested_user_agent
		)
		VALUES (
			$1,
			$2,
			$3,
			NULLIF($4::text, '')::inet,
			NULLIF($5::text, '')
		)
		RETURNING id::text, user_id::text, expires_at, created_at
	`,
		input.UserID,
		input.TokenHash,
		input.ExpiresAt,
		input.IPAddress,
		input.UserAgent,
	).Scan(
		&token.ID,
		&token.UserID,
		&token.ExpiresAt,
		&token.CreatedAt,
	)
	if err != nil {
		return domain.PasswordResetToken{}, fmt.Errorf("insert password reset token: %w", err)
	}

	metadata, err := json.Marshal(input.AuditMetadata)
	if err != nil {
		return domain.PasswordResetToken{}, fmt.Errorf("marshal password reset audit metadata: %w", err)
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
			'password.reset_requested',
			NULLIF($2::text, '')::inet,
			NULLIF($3::text, ''),
			$4
		)
	`, input.UserID, input.IPAddress, input.UserAgent, metadata)
	if err != nil {
		return domain.PasswordResetToken{}, fmt.Errorf("insert password reset audit event: %w", err)
	}

	if err := tx.Commit(ctx); err != nil {
		return domain.PasswordResetToken{}, fmt.Errorf("commit transaction: %w", err)
	}

	return token, nil
}

func (r *PasswordResetRepository) CompleteReset(
	ctx context.Context,
	input repository.CompletePasswordResetInput,
) (int64, error) {
	tx, err := r.db.Begin(ctx)
	if err != nil {
		return 0, fmt.Errorf("begin transaction: %w", err)
	}

	defer tx.Rollback(ctx)

	var userID string
	err = tx.QueryRow(ctx, `
		UPDATE password_reset_tokens
		SET used_at = now()
		WHERE token_hash = $1
		AND used_at IS NULL
		AND invalidated_at IS NULL
		AND expires_at > now()
		RETURNING user_id::text
	`, input.TokenHash).Scan(&userID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return 0, repository.ErrPasswordResetTokenInvalid
		}

		return 0, fmt.Errorf("consume password reset token: %w", err)
	}

	result, err := tx.Exec(ctx, `
		UPDATE credentials
		SET password_hash = $1,
			password_changed_at = now()
		WHERE user_id = $2
	`, input.NewPasswordHash, userID)
	if err != nil {
		return 0, fmt.Errorf("update credentials password hash: %w", err)
	}

	if result.RowsAffected() != 1 {
		return 0, fmt.Errorf("update credentials password hash: expected 1 row, affected %d", result.RowsAffected())
	}

	_, err = tx.Exec(ctx, `
		UPDATE password_reset_tokens
		SET invalidated_at = now()
		WHERE user_id = $1
		AND used_at IS NULL
		AND invalidated_at IS NULL
		AND expires_at > now()
	`, userID)
	if err != nil {
		return 0, fmt.Errorf("invalidate remaining password reset tokens: %w", err)
	}

	result, err = tx.Exec(ctx, `
		UPDATE sessions
		SET revoked_at = now()
		WHERE user_id = $1
		AND revoked_at IS NULL
		AND expires_at > now()
	`, userID)
	if err != nil {
		return 0, fmt.Errorf("revoke active sessions after password reset: %w", err)
	}

	revokedSessionCount := result.RowsAffected()
	metadata, err := json.Marshal(map[string]int64{
		"revoked_session_count": revokedSessionCount,
	})
	if err != nil {
		return 0, fmt.Errorf("marshal password reset completed audit metadata: %w", err)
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
			'password.reset_completed',
			NULLIF($2::text, '')::inet,
			NULLIF($3::text, ''),
			$4
		)
	`, userID, input.IPAddress, input.UserAgent, metadata)
	if err != nil {
		return 0, fmt.Errorf("insert password reset completed audit event: %w", err)
	}

	if err := tx.Commit(ctx); err != nil {
		return 0, fmt.Errorf("commit transaction: %w", err)
	}

	return revokedSessionCount, nil
}
