package repository

import (
	"context"
	"errors"

	"github.com/MatveySaduhin/easy_auth/internal/domain"
)

var ErrEmailAlreadyExists = errors.New("email already exists")

type UserRepository interface {
	CreateWithCredentials(ctx context.Context, email string, passwordHash string) (domain.User, error)
}
