package domain

import "time"

type User struct {
	ID            string
	Email         string
	EmailVerified bool
	Status        string
	CreatedAt     time.Time
	UpdatedAt     time.Time
}
