package handler

import (
	"database/sql"
	"log"
	"net/http"
	"strings"

	"github.com/dominikschulz/vboxadm-go/internal/authz"
	"github.com/dominikschulz/vboxadm-go/internal/config"
	"github.com/dominikschulz/vboxadm-go/internal/model"
	"github.com/dominikschulz/vboxadm-go/internal/session"
	"github.com/dominikschulz/vboxadm-go/internal/store"
	"github.com/dominikschulz/vboxadm-go/internal/view"
	"znkr.io/diff"
	"znkr.io/diff/textdiff"
)

// LogView is a struct for displaying a log entry in the template.
type LogView struct {
	ID          int
	ActorEmail  string
	Action      string
	TargetType  string
	TargetID    int
	StateBefore sql.NullString
	StateAfter  sql.NullString
	Diff        string
	CreatedAt   string
}

// LogHandler holds dependencies for the log viewer.
type LogHandler struct {
	cfg    *config.Config
	store  store.Store
	render *view.TemplateRenderer
	authz  *authz.Engine
}

// NewLogHandler creates a new handler instance.
func NewLogHandler(cfg *config.Config, st store.Store, render *view.TemplateRenderer) *LogHandler {
	return &LogHandler{
		cfg:    cfg,
		store:  st,
		render: render,
		authz:  authz.NewDefault(cfg),
	}
}

// WithAuthorizer attaches a shared CEL policy engine to the handler.
func (h *LogHandler) WithAuthorizer(az *authz.Engine) *LogHandler {
	if az != nil {
		h.authz = az
	}
	return h
}

func (h *LogHandler) authorizer() *authz.Engine {
	if h.authz == nil {
		h.authz = authz.NewDefault(h.cfg)
	}
	return h.authz
}

// ViewLog displays the changelog with search, domain filtering, and pagination.
func (h *LogHandler) ViewLog(w http.ResponseWriter, r *http.Request) {
	user, ok := session.GetUserFromContext(r.Context())
	if !ok {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}

	az := h.authorizer()
	canViewAll := az.Can(user, authz.ActionLogViewAll, authz.Resource{Type: "log"})
	canView := canViewAll || az.Can(user, authz.ActionLogView, authz.Resource{Type: "log"})
	if !canView {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}

	domainFilter := ""
	searchQuery := strings.TrimSpace(r.URL.Query().Get("q"))
	filter := store.LogListFilter{Search: searchQuery}

	switch {
	case canViewAll:
		domainFilter = strings.TrimSpace(r.URL.Query().Get("domain"))
		filter.ActorDomainName = domainFilter
	case az.HasExtraManagedDomains(user):
		domainFilter = strings.TrimSpace(r.URL.Query().Get("domain"))
		filter.ActorDomainNames = filterManagedDomainSelection(az.ManagedDomains(user), domainFilter)
	case user.IsDomainAdmin:
		domainID := user.DomainID
		filter.ActorDomainID = &domainID
	default:
		userID := user.UserID
		filter.ActorMailboxID = &userID
	}

	totalCount, err := h.store.CountLogs(r.Context(), filter)
	if err != nil {
		log.Printf("Failed to count logs: %v", err)
		http.Error(w, "Failed to fetch logs", http.StatusInternalServerError)
		return
	}

	page, perPage := parsePagination(r, 25)
	pagination := newPagination(page, perPage, totalCount, "/changelog", r.URL.Query())
	filter.Limit = pagination.PerPage
	filter.Offset = pagination.Offset

	entries, err := h.store.ListLogs(r.Context(), filter)
	if err != nil {
		log.Printf("Failed to fetch logs: %v", err)
		http.Error(w, "Failed to fetch logs", http.StatusInternalServerError)
		return
	}

	var logs []LogView
	for _, entry := range entries {
		left, right := "", ""
		if entry.StateBefore.Valid {
			left = entry.StateBefore.String
		}
		if entry.StateAfter.Valid {
			right = entry.StateAfter.String
		}
		logs = append(logs, LogView{
			ID:          entry.ID,
			ActorEmail:  entry.ActorEmail,
			Action:      entry.Action,
			TargetType:  entry.TargetType,
			TargetID:    entry.TargetID,
			StateBefore: entry.StateBefore,
			StateAfter:  entry.StateAfter,
			Diff:        textdiff.Unified(left, right, diff.Fast()),
			CreatedAt:   entry.CreatedAt,
		})
	}

	var filterDomains []model.Domain
	if canViewAll {
		filterDomains, _ = fetchManagedDomainsForUser(r.Context(), h.store, az, true)
	} else if az.HasExtraManagedDomains(user) {
		filterDomains, _ = fetchManagedDomainsForUser(r.Context(), h.store, az, false)
	}

	data := map[string]any{
		"Title":          trMsg(r, h.cfg, "changelog.title"),
		"ActiveNav":      "changelog",
		"Logs":           logs,
		"FilterDomains":  filterDomains,
		"SearchQuery":    searchQuery,
		"DomainFilter":   domainFilter,
		"ClearDomainURL": buildClearFilterURL("/changelog", r.URL.Query(), "domain"),
		"Pagination":     pagination,
	}
	h.render.Render(w, r, "log.html", data)
}
