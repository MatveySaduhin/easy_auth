package postgres

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/MatveySaduhin/easy_auth/internal/domain"
	"github.com/MatveySaduhin/easy_auth/internal/repository"
)

type UserRepository struct {
	db *pgxpool.Pool
}

func NewUserRepository(db *pgxpool.Pool) *UserRepository {
	return &UserRepository{
		db: db,
	}
}

func (r *UserRepository) CreateWithCredentials(ctx context.Context, email string, passwordHash string) (domain.User, error) {
	tx, err := r.db.Begin(ctx)
	if err != nil {
		return domain.User{}, fmt.Errorf("begin transaction: %w", err)
	}

	defer tx.Rollback(ctx)

	var user domain.User

	err = tx.QueryRow(ctx, `
		INSERT INTO users (email)
		VALUES ($1)
		RETURNING id::text, email, email_verified, status, created_at, updated_at
	`, email).Scan(
		&user.ID,
		&user.Email,
		&user.EmailVerified,
		&user.Status,
		&user.CreatedAt,
		&user.UpdatedAt,
	)

	if err != nil {
		if isUniqueViolation(err) {
			return domain.User{}, repository.ErrEmailAlreadyExists
		}

		return domain.User{}, fmt.Errorf("insert user: %w", err)
	}

	_, err = tx.Exec(ctx, `
		INSERT INTO credentials (user_id, password_hash)
		VALUES ($1, $2)
	`, user.ID, passwordHash)

	if err != nil {
		return domain.User{}, fmt.Errorf("insert credentials: %w", err)
	}

	_, err = tx.Exec(ctx, `
		INSERT INTO audit_events (user_id, event_type, metadata)
		VALUES ($1, $2, $3)
	`, user.ID, "user.registered", "{}")

	if err != nil {
		return domain.User{}, fmt.Errorf("insert audit event: %w", err)
	}

	if err := tx.Commit(ctx); err != nil {
		return domain.User{}, fmt.Errorf("commit transaction: %w", err)
	}

	return user, nil
}

func isUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError

	if errors.As(err, &pgErr) {
		return pgErr.Code == "23505"
	}

	return false
}
