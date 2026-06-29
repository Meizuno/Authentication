package handler

import (
	"errors"
	"log/slog"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/myronovy/authentication/src/internal/audit"
	"github.com/myronovy/authentication/src/internal/service"
)

// AdminHandler exposes the runtime allow-list management API. Every route is
// gated by AuthMiddleware + RequireAdmin in the router, and every mutation is
// written to the audit log with the acting admin's id.
type AdminHandler struct {
	configSvc service.ConfigService
}

func NewAdminHandler(configSvc service.ConfigService) *AdminHandler {
	return &AdminHandler{configSvc: configSvc}
}

func (h *AdminHandler) actor(c *gin.Context) string {
	id, _ := userIDFromContext(c)
	return id.String()
}

func (h *AdminHandler) ListAllowedEmails(c *gin.Context) {
	emails, err := h.configSvc.ListAllowedEmails(c.Request.Context())
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to list emails"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"emails": emails})
}

func (h *AdminHandler) AddAllowedEmail(c *gin.Context) {
	var body struct {
		Email string `json:"email"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid body"})
		return
	}
	by := h.actor(c)
	if err := h.configSvc.AddAllowedEmail(c.Request.Context(), body.Email, by); err != nil {
		if errors.Is(err, service.ErrInvalidEmail) {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid email"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to add email"})
		return
	}
	audit.Event(c.Request.Context(), "admin_allowlist", "email_added",
		slog.String("email", body.Email), slog.String("by", by))
	c.JSON(http.StatusOK, gin.H{"status": "added"})
}

func (h *AdminHandler) RemoveAllowedEmail(c *gin.Context) {
	var body struct {
		Email string `json:"email"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid body"})
		return
	}
	by := h.actor(c)
	if err := h.configSvc.RemoveAllowedEmail(c.Request.Context(), body.Email); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to remove email"})
		return
	}
	audit.Event(c.Request.Context(), "admin_allowlist", "email_removed",
		slog.String("email", body.Email), slog.String("by", by))
	c.JSON(http.StatusOK, gin.H{"status": "removed"})
}

func (h *AdminHandler) ListAllowedRedirectURLs(c *gin.Context) {
	urls, err := h.configSvc.ListAllowedRedirectURLs(c.Request.Context())
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to list urls"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"urls": urls})
}

func (h *AdminHandler) AddAllowedRedirectURL(c *gin.Context) {
	var body struct {
		URL string `json:"url"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid body"})
		return
	}
	by := h.actor(c)
	if err := h.configSvc.AddAllowedRedirectURL(c.Request.Context(), body.URL, by); err != nil {
		if errors.Is(err, service.ErrInvalidRedirectURL) {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid redirect url (must be an absolute http(s) URL)"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to add url"})
		return
	}
	audit.Event(c.Request.Context(), "admin_allowlist", "redirect_added",
		slog.String("url", body.URL), slog.String("by", by))
	c.JSON(http.StatusOK, gin.H{"status": "added"})
}

func (h *AdminHandler) RemoveAllowedRedirectURL(c *gin.Context) {
	var body struct {
		URL string `json:"url"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid body"})
		return
	}
	by := h.actor(c)
	if err := h.configSvc.RemoveAllowedRedirectURL(c.Request.Context(), body.URL); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to remove url"})
		return
	}
	audit.Event(c.Request.Context(), "admin_allowlist", "redirect_removed",
		slog.String("url", body.URL), slog.String("by", by))
	c.JSON(http.StatusOK, gin.H{"status": "removed"})
}

// AdminUI serves the embedded single-page admin console. The page itself is
// static and unauthenticated; its JS reads the access_token cookie and calls the
// /admin/api/* routes, which enforce admin access.
func (h *AdminHandler) AdminUI(c *gin.Context) {
	c.Data(http.StatusOK, "text/html; charset=utf-8", adminUIHTML)
}
