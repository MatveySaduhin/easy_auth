package notification

import "context"

type PasswordResetNotifier interface {
	NotifyPasswordReset(ctx context.Context, token string)
}
