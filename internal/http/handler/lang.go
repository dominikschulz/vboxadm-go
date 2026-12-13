package handler

import (
	"net/http"
	"strings"

	"github.com/dominikschulz/vboxadm-go/internal/config"
	"github.com/dominikschulz/vboxadm-go/internal/i18n"
)

// LangHandler handles switching the user's UI language cookie.
type LangHandler struct {
	cfg *config.Config
}

// NewLangHandler creates a new LangHandler.
func NewLangHandler(cfg *config.Config) *LangHandler {
	return &LangHandler{cfg: cfg}
}

// SwitchLanguage sets the vboxadm_lang cookie and redirects safely back to return_to.
func (h *LangHandler) SwitchLanguage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	_ = r.ParseForm()
	lang := i18n.NormalizeLocale(r.FormValue("lang"))
	if lang == "" {
		if h.cfg != nil {
			lang = h.cfg.DefaultLocale()
		} else {
			lang = "en"
		}
	}
	secure := true
	if h.cfg != nil {
		secure = h.cfg.CookieSecure()
	}
	i18n.SetLangCookie(w, lang, secure)

	returnTo := strings.TrimSpace(r.FormValue("return_to"))
	if !isSafeReturnTo(returnTo) {
		returnTo = "/"
	}
	http.Redirect(w, r, returnTo, http.StatusSeeOther)
}
