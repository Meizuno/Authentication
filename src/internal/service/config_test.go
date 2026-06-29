package service

import (
	"context"
	"errors"
	"testing"

	"github.com/myronovy/authentication/src/internal/config"
)

func TestIsEmailAllowedEmptyAllowsAll(t *testing.T) {
	cs := NewConfigService(&config.Config{}, newFakeAllowlistRepo())
	if !cs.IsEmailAllowed(context.Background(), "anyone@example.com") {
		t.Fatal("empty allow-list should allow all (original behaviour)")
	}
}

func TestIsEmailAllowedHonorsEnvAndDB(t *testing.T) {
	repo := newFakeAllowlistRepo()
	repo.emails["db@example.com"] = struct{}{}
	cs := NewConfigService(&config.Config{AllowedEmails: []string{"env@example.com"}}, repo)
	ctx := context.Background()

	for _, e := range []string{"env@example.com", "ENV@Example.com", "db@example.com"} {
		if !cs.IsEmailAllowed(ctx, e) {
			t.Fatalf("%s should be allowed (env ∪ db, case-insensitive)", e)
		}
	}
	if cs.IsEmailAllowed(ctx, "nope@example.com") {
		t.Fatal("unlisted email must be denied once a list exists")
	}
}

func TestIsEmailAllowedAdminsAlwaysAllowed(t *testing.T) {
	cs := NewConfigService(&config.Config{
		AllowedEmails: []string{"someone@example.com"},
		AdminEmails:   []string{"boss@example.com"},
	}, newFakeAllowlistRepo())
	if !cs.IsEmailAllowed(context.Background(), "boss@example.com") {
		t.Fatal("admin email must always be able to sign in (no lockout)")
	}
}

func TestAddAllowedEmailValidatesAndNormalizes(t *testing.T) {
	cs := NewConfigService(&config.Config{}, newFakeAllowlistRepo())
	ctx := context.Background()

	if err := cs.AddAllowedEmail(ctx, "not-an-email", "tester"); !errors.Is(err, ErrInvalidEmail) {
		t.Fatalf("expected ErrInvalidEmail, got %v", err)
	}
	if err := cs.AddAllowedEmail(ctx, "Good@Example.com", "tester"); err != nil {
		t.Fatalf("valid email rejected: %v", err)
	}
	if !cs.IsEmailAllowed(ctx, "good@example.com") {
		t.Fatal("added email should be allowed and matched case-insensitively")
	}
}

func TestAddAllowedRedirectURLValidates(t *testing.T) {
	cs := NewConfigService(&config.Config{}, newFakeAllowlistRepo())
	ctx := context.Background()

	for _, bad := range []string{"/relative", "javascript:alert(1)", "ftp://host/x", "notaurl", ""} {
		if err := cs.AddAllowedRedirectURL(ctx, bad, "t"); !errors.Is(err, ErrInvalidRedirectURL) {
			t.Fatalf("%q: expected ErrInvalidRedirectURL, got %v", bad, err)
		}
	}

	const good = "https://app.meizuno.com/api/auth/callback"
	if err := cs.AddAllowedRedirectURL(ctx, good, "t"); err != nil {
		t.Fatalf("valid url rejected: %v", err)
	}
	if !cs.IsRedirectAllowed(ctx, good) {
		t.Fatal("added redirect url should be allowed")
	}
	if cs.IsRedirectAllowed(ctx, "https://app.meizuno.com/other") {
		t.Fatal("redirect matching must be exact, not prefix")
	}
}

func TestIsRedirectAllowedEnvFloor(t *testing.T) {
	cs := NewConfigService(&config.Config{AllowedRedirectURLs: []string{"https://env.example.com/cb"}}, newFakeAllowlistRepo())
	if !cs.IsRedirectAllowed(context.Background(), "https://env.example.com/cb") {
		t.Fatal("env-configured redirect (floor) should always be allowed")
	}
}
