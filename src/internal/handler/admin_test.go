package handler

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/myronovy/authentication/src/internal/config"
	"github.com/myronovy/authentication/src/internal/domain"
	"github.com/myronovy/authentication/src/internal/service"
	"github.com/myronovy/authentication/src/internal/signing"
)

func newTestRouter(svc service.AuthService) *gin.Engine {
	gin.SetMode(gin.TestMode)
	cfg := &config.Config{}
	signer, err := signing.NewSigner(signing.AlgHS256, "", []byte("test-secret-that-is-at-least-32-bytes-long"))
	if err != nil {
		panic(err)
	}
	configSvc := service.NewConfigService(cfg, emptyAllowlistRepo{})
	authHandler := NewAuthHandler(svc, cfg, signer, configSvc)
	adminHandler := NewAdminHandler(configSvc)
	return NewRouter(authHandler, adminHandler, svc, cfg)
}

func TestAdminAPIRejectsNonAdmin(t *testing.T) {
	svc := &mockAuthService{getMeUser: &domain.User{ID: uuid.New(), Role: domain.RoleUser}}
	r := newTestRouter(svc)

	req := httptest.NewRequest(http.MethodGet, "/admin/api/allowed-emails", nil)
	req.Header.Set("Authorization", "Bearer x")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusForbidden {
		t.Fatalf("non-admin: got status %d, want 403", w.Code)
	}
}

func TestAdminAPIAllowsAdmin(t *testing.T) {
	svc := &mockAuthService{getMeUser: &domain.User{ID: uuid.New(), Role: domain.RoleAdmin}}
	r := newTestRouter(svc)

	req := httptest.NewRequest(http.MethodGet, "/admin/api/allowed-emails", nil)
	req.Header.Set("Authorization", "Bearer x")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("admin: got status %d, want 200", w.Code)
	}
	if !strings.Contains(w.Body.String(), "emails") {
		t.Fatalf("unexpected body: %s", w.Body.String())
	}
}

func TestAdminAPIRequiresAuth(t *testing.T) {
	r := newTestRouter(&mockAuthService{})

	// No Authorization header at all → AuthMiddleware rejects before RequireAdmin.
	req := httptest.NewRequest(http.MethodGet, "/admin/api/allowed-emails", nil)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("no auth: got status %d, want 401", w.Code)
	}
}

func TestAdminUIServedPublicly(t *testing.T) {
	r := newTestRouter(&mockAuthService{})

	req := httptest.NewRequest(http.MethodGet, "/admin", nil)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("admin UI: got status %d, want 200", w.Code)
	}
	if !strings.Contains(w.Body.String(), "Auth Admin") {
		t.Fatal("admin UI HTML was not served")
	}
}
