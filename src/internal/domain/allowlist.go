package domain

import (
	"context"
	"time"

	"github.com/google/uuid"
)

// AllowedEmail is an email permitted to sign in, managed at runtime by admins.
type AllowedEmail struct {
	ID        uuid.UUID `gorm:"type:uuid;primaryKey"`
	Email     string    `gorm:"uniqueIndex;not null"`
	CreatedBy string    // who added it, for the audit trail
	CreatedAt time.Time
}

func (AllowedEmail) TableName() string { return "allowed_emails" }

// AllowedRedirectURL is a post-login redirect target permitted at runtime.
type AllowedRedirectURL struct {
	ID        uuid.UUID `gorm:"type:uuid;primaryKey"`
	URL       string    `gorm:"column:url;uniqueIndex;not null"`
	CreatedBy string
	CreatedAt time.Time
}

func (AllowedRedirectURL) TableName() string { return "allowed_redirect_urls" }

// AllowlistRepository persists the runtime allow-lists.
type AllowlistRepository interface {
	ListEmails(ctx context.Context) ([]AllowedEmail, error)
	AddEmail(ctx context.Context, email, createdBy string) error
	RemoveEmail(ctx context.Context, email string) error

	ListRedirectURLs(ctx context.Context) ([]AllowedRedirectURL, error)
	AddRedirectURL(ctx context.Context, url, createdBy string) error
	RemoveRedirectURL(ctx context.Context, url string) error
}
