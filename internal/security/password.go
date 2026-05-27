package security

import (
	"fmt"

	"golang.org/x/crypto/bcrypt"
)

const (
	dummyPassword     = "dummy-password-for-timing-equalization"
	dummyPasswordHash = "$2a$10$Um7nczBjVOVTjvUH/u3Sn.GJ8VCrhT7fNNvOpz36JSrEEeztuL10W"
)

type BcryptHasher struct {
	cost int
}

func NewBcryptHasher() *BcryptHasher {
	return &BcryptHasher{
		cost: bcrypt.DefaultCost,
	}
}

func (h *BcryptHasher) Hash(password string) (string, error) {
	hash, err := bcrypt.GenerateFromPassword([]byte(password), h.cost)
	if err != nil {
		return "", fmt.Errorf("hash password: %w", err)
	}

	return string(hash), nil
}

func (h *BcryptHasher) Compare(password string, hash string) error {
	if err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)); err != nil {
		return fmt.Errorf("compare password: %w", err)
	}

	return nil
}

func (h *BcryptHasher) CompareDummy(password string) error {
	if err := bcrypt.CompareHashAndPassword([]byte(dummyPasswordHash), []byte(password)); err != nil {
		return fmt.Errorf("compare dummy password: %w", err)
	}

	return nil
}
