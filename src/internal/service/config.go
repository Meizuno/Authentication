package service

import (
	"context"
	"errors"
	"net/mail"
	"net/url"
	"strings"

	"github.com/myronovy/authentication/src/internal/config"
	"github.com/myronovy/authentication/src/internal/domain"
)

var (
	ErrInvalidEmail       = errors.New("invalid email")
	ErrInvalidRedirectURL = errors.New("invalid redirect url")
)

// ConfigService answers the login allow-list questions and lets admins manage
// the runtime allow-lists. The effective allow-list is always the UNION of the
// env-configured floor (ALLOWED_EMAILS / ALLOWED_REDIRECT_URLS, plus ADMIN_EMAILS
// for logins) and the DB tables, so editing the DB can never lock out the
// env-pinned entries or the admins.
type ConfigService interface {
	IsEmailAllowed(ctx context.Context, email string) bool
	IsRedirectAllowed(ctx context.Context, redirectURL string) bool

	ListAllowedEmails(ctx context.Context) ([]string, error)
	AddAllowedEmail(ctx context.Context, email, by string) error
	RemoveAllowedEmail(ctx context.Context, email string) error

	ListAllowedRedirectURLs(ctx context.Context) ([]string, error)
	AddAllowedRedirectURL(ctx context.Context, redirectURL, by string) error
	RemoveAllowedRedirectURL(ctx context.Context, redirectURL string) error
}

type configService struct {
	cfg  *config.Config
	repo domain.AllowlistRepository
}

func NewConfigService(cfg *config.Config, repo domain.AllowlistRepository) ConfigService {
	return &configService{cfg: cfg, repo: repo}
}

// IsEmailAllowed reports whether the email may sign in. The allow-list is the
// union of ALLOWED_EMAILS (env), ADMIN_EMAILS (env), and the DB allowed_emails
// table. It is fail-CLOSED: an empty allow-list permits NO ONE (never everyone),
// so a misconfiguration, an empty DB, or a wiped allow-list denies access rather
// than opening the door. Admins in ADMIN_EMAILS are always included, so they can
// always bootstrap and are never locked out. Matching is case-insensitive.
func (s *configService) IsEmailAllowed(ctx context.Context, email string) bool {
	want := strings.ToLower(strings.TrimSpace(email))

	allowed := make(map[string]struct{})
	add := func(list []string) {
		for _, e := range list {
			allowed[strings.ToLower(strings.TrimSpace(e))] = struct{}{}
		}
	}
	add(s.cfg.AllowedEmails)
	add(s.cfg.AdminEmails) // admins can always reach the login (and the admin page)

	if rows, err := s.repo.ListEmails(ctx); err == nil {
		for _, r := range rows {
			allowed[strings.ToLower(strings.TrimSpace(r.Email))] = struct{}{}
		}
	}

	_, ok := allowed[want]
	return ok
}

// IsRedirectAllowed reports whether redirectURL is a permitted post-login
// target. A redirect back to the auth service's OWN origin is always allowed —
// the session cookies already live there, so it cannot leak tokens to a third
// party; this lets first-party pages such as /admin complete the OAuth
// round-trip without being added to the allow-list. Cross-origin targets must
// exactly match an entry in the env floor or the DB (the open-redirect guard).
func (s *configService) IsRedirectAllowed(ctx context.Context, redirectURL string) bool {
	if s.isSelfOrigin(redirectURL) {
		return true
	}
	for _, u := range s.cfg.AllowedRedirectURLs {
		if redirectURL == u {
			return true
		}
	}
	rows, err := s.repo.ListRedirectURLs(ctx)
	if err != nil {
		return false
	}
	for _, r := range rows {
		if redirectURL == r.URL {
			return true
		}
	}
	return false
}

// isSelfOrigin reports whether raw points at the auth service's own scheme+host,
// derived from GoogleCallbackURL. Same-origin redirects are not open redirects.
func (s *configService) isSelfOrigin(raw string) bool {
	self, err := url.Parse(s.cfg.GoogleCallbackURL)
	if err != nil || self.Host == "" {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return false
	}
	return u.Scheme == self.Scheme && u.Host == self.Host
}

func (s *configService) ListAllowedEmails(ctx context.Context) ([]string, error) {
	rows, err := s.repo.ListEmails(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(rows))
	for _, r := range rows {
		out = append(out, r.Email)
	}
	return out, nil
}

func (s *configService) AddAllowedEmail(ctx context.Context, email, by string) error {
	normalized, err := normalizeEmail(email)
	if err != nil {
		return err
	}
	return s.repo.AddEmail(ctx, normalized, by)
}

func (s *configService) RemoveAllowedEmail(ctx context.Context, email string) error {
	normalized, err := normalizeEmail(email)
	if err != nil {
		return err
	}
	return s.repo.RemoveEmail(ctx, normalized)
}

func (s *configService) ListAllowedRedirectURLs(ctx context.Context) ([]string, error) {
	rows, err := s.repo.ListRedirectURLs(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(rows))
	for _, r := range rows {
		out = append(out, r.URL)
	}
	return out, nil
}

func (s *configService) AddAllowedRedirectURL(ctx context.Context, redirectURL, by string) error {
	if err := validateRedirectURL(redirectURL); err != nil {
		return err
	}
	return s.repo.AddRedirectURL(ctx, redirectURL, by)
}

func (s *configService) RemoveAllowedRedirectURL(ctx context.Context, redirectURL string) error {
	return s.repo.RemoveRedirectURL(ctx, strings.TrimSpace(redirectURL))
}

func normalizeEmail(email string) (string, error) {
	trimmed := strings.TrimSpace(email)
	addr, err := mail.ParseAddress(trimmed)
	if err != nil || addr.Address != trimmed {
		return "", ErrInvalidEmail
	}
	return strings.ToLower(trimmed), nil
}

// validateRedirectURL enforces that the value is an absolute http(s) URL with a
// host. Exact-match matching still applies at login; this only rejects junk
// (relative paths, javascript:, missing host) before it can ever be stored.
func validateRedirectURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return ErrInvalidRedirectURL
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return ErrInvalidRedirectURL
	}
	return nil
}
