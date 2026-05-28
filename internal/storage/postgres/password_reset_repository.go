package postgres

import (
	"context"
	"encoding/json"
	"fmt"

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
