package domain

import "time"

type AuditEvent struct {
	Type      string
	IPAddress *string
	UserAgent *string
	Metadata  map[string]any
	CreatedAt time.Time
}
