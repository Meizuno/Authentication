package handler

import _ "embed"

// adminUIHTML is the single-page admin console, embedded so the binary stays
// self-contained. Served by AdminHandler.AdminUI at GET /admin.
//
//go:embed admin_ui.html
var adminUIHTML []byte
