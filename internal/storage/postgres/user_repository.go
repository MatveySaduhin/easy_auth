package postgres

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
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

func (r *UserRepository) FindByEmailWithCredentials(
	ctx context.Context,
	email string,
) (repository.UserWithCredentials, error) {
	var result repository.UserWithCredentials

	err := r.db.QueryRow(ctx, `
		SELECT
			u.id::text,
			u.email,
			u.email_verified,
			u.status,
			u.created_at,
			u.updated_at,
			c.password_hash
		FROM users u
		JOIN credentials c ON c.user_id = u.id
		WHERE u.email = $1
	`, email).Scan(
		&result.User.ID,
		&result.User.Email,
		&result.User.EmailVerified,
		&result.User.Status,
		&result.User.CreatedAt,
		&result.User.UpdatedAt,
		&result.PasswordHash,
	)

	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return repository.UserWithCredentials{}, repository.ErrUserNotFound
		}

		return repository.UserWithCredentials{}, fmt.Errorf("find user with credentials: %w", err)
	}

	return result, nil
}

func (r *UserRepository) FindByEmail(ctx context.Context, email string) (domain.User, error) {
	var user domain.User

	err := r.db.QueryRow(ctx, `
		SELECT
			id::text,
			email,
			email_verified,
			status,
			created_at,
			updated_at
		FROM users
		WHERE email = $1
	`, email).Scan(
		&user.ID,
		&user.Email,
		&user.EmailVerified,
		&user.Status,
		&user.CreatedAt,
		&user.UpdatedAt,
	)

	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return domain.User{}, repository.ErrUserNotFound
		}

		return domain.User{}, fmt.Errorf("find user by email: %w", err)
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
