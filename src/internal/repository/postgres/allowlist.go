package postgres

import (
	"context"

	"github.com/google/uuid"
	"github.com/myronovy/authentication/src/internal/domain"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

type allowlistRepository struct {
	db *gorm.DB
}

func NewAllowlistRepository(db *gorm.DB) domain.AllowlistRepository {
	return &allowlistRepository{db: db}
}

func (r *allowlistRepository) ListEmails(ctx context.Context) ([]domain.AllowedEmail, error) {
	var rows []domain.AllowedEmail
	err := r.db.WithContext(ctx).Order("email").Find(&rows).Error
	return rows, err
}

func (r *allowlistRepository) AddEmail(ctx context.Context, email, createdBy string) error {
	// Idempotent: re-adding an existing entry is a no-op rather than an error.
	return r.db.WithContext(ctx).
		Clauses(clause.OnConflict{Columns: []clause.Column{{Name: "email"}}, DoNothing: true}).
		Create(&domain.AllowedEmail{ID: uuid.New(), Email: email, CreatedBy: createdBy}).Error
}

func (r *allowlistRepository) RemoveEmail(ctx context.Context, email string) error {
	return r.db.WithContext(ctx).Where("email = ?", email).Delete(&domain.AllowedEmail{}).Error
}

func (r *allowlistRepository) ListRedirectURLs(ctx context.Context) ([]domain.AllowedRedirectURL, error) {
	var rows []domain.AllowedRedirectURL
	err := r.db.WithContext(ctx).Order("url").Find(&rows).Error
	return rows, err
}

func (r *allowlistRepository) AddRedirectURL(ctx context.Context, url, createdBy string) error {
	return r.db.WithContext(ctx).
		Clauses(clause.OnConflict{Columns: []clause.Column{{Name: "url"}}, DoNothing: true}).
		Create(&domain.AllowedRedirectURL{ID: uuid.New(), URL: url, CreatedBy: createdBy}).Error
}

func (r *allowlistRepository) RemoveRedirectURL(ctx context.Context, url string) error {
	return r.db.WithContext(ctx).Where("url = ?", url).Delete(&domain.AllowedRedirectURL{}).Error
}
