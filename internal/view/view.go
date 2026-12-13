package view

import (
	"bytes"
	"database/sql"
	"fmt"
	"html/template"
	"log"
	"math"
	"net/http"
	"path/filepath"
	"strings"

	"github.com/dominikschulz/vboxadm-go/internal/authz"
	"github.com/dominikschulz/vboxadm-go/internal/config"
	"github.com/dominikschulz/vboxadm-go/internal/i18n"
	"github.com/dominikschulz/vboxadm-go/internal/session"
)

// DiffLine represents a single line of a unified diff for syntax-highlighted rendering.
type DiffLine struct {
	Text  string
	Class string
}

// WebmailView exposes companion webmailer link settings to templates.
type WebmailView struct {
	Enabled bool
	URL     string
	Label   string
	NewTab  bool
}

// TemplateRenderer holds dependencies for rendering templates.
type TemplateRenderer struct {
	cfg      *config.Config
	baseTmpl *template.Template
	authz    *authz.Engine
}

// New creates a new TemplateRenderer.
func New(cfg *config.Config) (*TemplateRenderer, error) {
	if cfg == nil {
		cfg = &config.Config{}
	}

	// Base function map used at parse time; request-bound functions (t, can, webmailURL)
	// are overridden on a cloned template per Render() call.
	funcMap := template.FuncMap{
		"toMB":              toMB,
		"formatBytes":       formatBytes,
		"quotaPercent":      quotaPercent,
		"quotaPercentExact": quotaPercentExact,
		"quotaStatusClass":  quotaStatusClass,
		"formatDate":        formatDate,
		"formatDateTime":    formatDateTime,
		"diffLines":         diffLines,
		"t": func(key string, args ...any) string {
			return i18n.T("en", key, args...)
		},
		"can": func(_ string) bool {
			return false
		},
		"webmailURL": func(email string) string {
			return cfg.WebmailURLFor(email)
		},
		"upper": strings.ToUpper,
	}

	basePath := filepath.Join(cfg.Web.TemplatesPrefix, "web", "templates")

	tmpl, err := template.New("vboxadm").Funcs(funcMap).ParseGlob(filepath.Join(basePath, "*.html"))
	if err != nil {
		return nil, fmt.Errorf("error parsing templates: %w", err)
	}

	return &TemplateRenderer{
		cfg:      cfg,
		baseTmpl: tmpl,
		authz:    authz.NewDefault(cfg),
	}, nil
}

// WithAuthorizer attaches a shared CEL policy engine to the renderer.
func (tr *TemplateRenderer) WithAuthorizer(az *authz.Engine) *TemplateRenderer {
	if tr != nil && az != nil {
		tr.authz = az
	}
	return tr
}

// toMB is a helper function for the template to convert bytes to megabytes.
func toMB(sizeBytes int64) int64 {
	if sizeBytes == 0 {
		return 0
	}
	return sizeBytes / 1024 / 1024
}

// formatBytes formats a byte count into a human-readable string using binary (1024) units.
func formatBytes(b int64) string {
	if b <= 0 {
		return "0 B"
	}
	const (
		kb = int64(1024)
		mb = kb * 1024
		gb = mb * 1024
		tb = gb * 1024
	)
	formatUnit := func(val, unit int64, suffix string) string {
		if val%unit == 0 {
			return fmt.Sprintf("%d %s", val/unit, suffix)
		}
		return fmt.Sprintf("%.1f %s", float64(val)/float64(unit), suffix)
	}
	switch {
	case b >= tb:
		return formatUnit(b, tb, "TB")
	case b >= gb:
		return formatUnit(b, gb, "GB")
	case b >= mb:
		return formatUnit(b, mb, "MB")
	case b >= kb:
		return formatUnit(b, kb, "KB")
	default:
		return fmt.Sprintf("%d B", b)
	}
}

// quotaPercentExact returns the rounded usage percentage (unclamped above 100%).
func quotaPercentExact(used, limit int64) int {
	if limit <= 0 || used <= 0 {
		return 0
	}
	return int(math.Round(float64(used) * 100.0 / float64(limit)))
}

// quotaPercent returns the usage percentage clamped to [0, 100] for HTML <progress>.
func quotaPercent(used, limit int64) int {
	pct := quotaPercentExact(used, limit)
	if pct > 100 {
		return 100
	}
	return pct
}

// quotaStatusClass returns the CSS modifier class for a mailbox's quota usage level.
func quotaStatusClass(used, limit int64) string {
	if limit <= 0 {
		return "quota-ok"
	}
	pct := quotaPercentExact(used, limit)
	switch {
	case pct >= 95:
		return "quota-danger"
	case pct >= 80:
		return "quota-warn"
	default:
		return "quota-ok"
	}
}

// formatDate formats an sql.NullTime as YYYY-MM-DD for HTML <input type="date">,
// or returns an empty string when NULL/invalid.
func formatDate(nt sql.NullTime) string {
	if !nt.Valid {
		return ""
	}
	return nt.Time.Format("2006-01-02")
}

// formatDateTime formats an sql.NullTime as YYYY-MM-DD HH:MM UTC for tooltips/labels.
func formatDateTime(nt sql.NullTime) string {
	if !nt.Valid {
		return ""
	}
	return nt.Time.UTC().Format("2006-01-02 15:04 UTC")
}

// diffLines splits a unified diff string into classified lines for CSS highlighting.
func diffLines(diff string) []DiffLine {
	trimmed := strings.TrimSuffix(diff, "\n")
	if trimmed == "" {
		return nil
	}
	rawLines := strings.Split(trimmed, "\n")
	out := make([]DiffLine, 0, len(rawLines))
	for _, line := range rawLines {
		cls := "diff-ctx"
		switch {
		case strings.HasPrefix(line, "+++") || strings.HasPrefix(line, "---"):
			cls = "diff-header"
		case strings.HasPrefix(line, "@@"):
			cls = "diff-hunk"
		case strings.HasPrefix(line, "+"):
			cls = "diff-add"
		case strings.HasPrefix(line, "-"):
			cls = "diff-del"
		}
		out = append(out, DiffLine{Text: line, Class: cls})
	}
	return out
}

func safeReturnPath(r *http.Request) string {
	if r == nil || r.URL == nil {
		return "/"
	}
	uri := r.URL.RequestURI()
	if uri == "" || !strings.HasPrefix(uri, "/") || strings.HasPrefix(uri, "//") || strings.ContainsAny(uri, "\r\n\\") {
		return "/"
	}
	return uri
}

// Render executes a template with the given data.
// It clones the parsed prototype template per request so locale- and user-scoped
// template helpers (t, can, webmailURL) remain concurrency-safe.
func (tr *TemplateRenderer) Render(w http.ResponseWriter, r *http.Request, name string, data map[string]any) {
	if data == nil {
		data = make(map[string]any)
	}
	u, _ := session.GetUserFromContext(r.Context())
	data["CurrentUser"] = u

	defaultLocale := "en"
	if tr.cfg != nil {
		defaultLocale = tr.cfg.DefaultLocale()
	}
	lang := i18n.ResolveLocale(r, defaultLocale)
	data["Lang"] = lang
	data["SupportedLangs"] = i18n.SupportedLocales
	data["CurrentPath"] = safeReturnPath(r)

	az := tr.authz
	if az == nil {
		az = authz.NewDefault(tr.cfg)
	}
	data["Perms"] = az.ViewPermissions(u)

	wm := WebmailView{}
	if tr.cfg != nil && tr.cfg.Webmail.Enabled {
		if wmURL := tr.cfg.WebmailURLFor(u.Email); wmURL != "" {
			label := tr.cfg.WebmailLabel()
			if label == "" {
				label = i18n.T(lang, "nav.webmail")
			}
			wm = WebmailView{
				Enabled: true,
				URL:     wmURL,
				Label:   label,
				NewTab:  tr.cfg.WebmailOpenInNewTab(),
			}
		}
	}
	data["Webmail"] = wm

	flashErr := GetFlash(w, r, "error")
	if errVal, ok := data["Error"]; !ok || errVal == nil || fmt.Sprint(errVal) == "" {
		if flashErr != "" {
			data["Error"] = flashErr
		}
	}

	flashSuccess := GetFlash(w, r, "success")
	if succVal, ok := data["Success"]; !ok || succVal == nil || fmt.Sprint(succVal) == "" {
		if flashSuccess != "" {
			data["Success"] = flashSuccess
		}
	}

	cloned, err := tr.baseTmpl.Clone()
	if err != nil {
		log.Printf("Error cloning template %s: %v", name, err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	cloned.Funcs(template.FuncMap{
		"t": func(key string, args ...any) string {
			return i18n.T(lang, key, args...)
		},
		"can": func(action string) bool {
			return az.Can(u, action, authz.Resource{})
		},
		"webmailURL": func(email string) string {
			if tr.cfg == nil {
				return ""
			}
			return tr.cfg.WebmailURLFor(email)
		},
	})

	var buf bytes.Buffer
	if err := cloned.ExecuteTemplate(&buf, name, data); err != nil {
		log.Printf("Error executing template %s: %v", name, err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = buf.WriteTo(w)
}
