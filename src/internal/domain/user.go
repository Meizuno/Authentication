package domain

import (
	"context"
	"time"

	"github.com/google/uuid"
)

// Role is a user's global authorization level.
const (
	RoleUser  = "user"
	RoleAdmin = "admin"
)

type User struct {
	ID        uuid.UUID `gorm:"type:uuid;primaryKey"`
	Email     string    `gorm:"uniqueIndex;not null"`
	Name      string
	AvatarURL string
	Role      string `gorm:"not null;default:user"`
	CreatedAt time.Time
	UpdatedAt time.Time
}

// IsAdmin reports whether the user holds the admin role.
func (u *User) IsAdmin() bool { return u.Role == RoleAdmin }

type UserRepository interface {
	FindByEmail(ctx context.Context, email string) (*User, error)
	FindByID(ctx context.Context, id uuid.UUID) (*User, error)
	Create(ctx context.Context, user *User) error
	// UpdateRole sets a user's role (used to sync the admin set from ADMIN_EMAILS).
	UpdateRole(ctx context.Context, id uuid.UUID, role string) error
}
