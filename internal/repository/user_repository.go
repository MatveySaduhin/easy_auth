package repository

import (
	"context"
	"errors"

	"github.com/MatveySaduhin/easy_auth/internal/domain"
)

var (
	ErrEmailAlreadyExists = errors.New("email already exists")
	ErrUserNotFound       = errors.New("user not found")
)

type UserWithCredentials struct {
	User         domain.User
	PasswordHash string
}

type UserRepository interface {
	CreateWithCredentials(ctx context.Context, email string, passwordHash string) (domain.User, error)
	FindByEmail(ctx context.Context, email string) (domain.User, error)
	FindByEmailWithCredentials(ctx context.Context, email string) (UserWithCredentials, error)
}
