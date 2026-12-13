package handler

import (
	"context"
	"database/sql"
	"errors"
	"log"
	"net/http"
	"strconv"
	"strings"

	"github.com/dominikschulz/vboxadm-go/internal/auditlog"
	"github.com/dominikschulz/vboxadm-go/internal/authz"
	"github.com/dominikschulz/vboxadm-go/internal/config"
	"github.com/dominikschulz/vboxadm-go/internal/model"
	"github.com/dominikschulz/vboxadm-go/internal/session"
	"github.com/dominikschulz/vboxadm-go/internal/store"
	"github.com/dominikschulz/vboxadm-go/internal/view"
)

// AliasesHandler holds the dependencies for the aliases handlers.
type AliasesHandler struct {
	cfg    *config.Config
	store  store.Store
	render *view.TemplateRenderer
	logger *auditlog.Logger
	authz  *authz.Engine
}

// NewAliasesHandler creates a new handler with its dependencies.
func NewAliasesHandler(cfg *config.Config, st store.Store, render *view.TemplateRenderer, logger *auditlog.Logger) *AliasesHandler {
	return &AliasesHandler{
		cfg:    cfg,
		store:  st,
		render: render,
		logger: logger,
		authz:  authz.NewDefault(cfg),
	}
}

// WithAuthorizer attaches a shared CEL policy engine to the handler.
func (h *AliasesHandler) WithAuthorizer(az *authz.Engine) *AliasesHandler {
	if az != nil {
		h.authz = az
	}
	return h
}

func (h *AliasesHandler) authorizer() *authz.Engine {
	if h.authz == nil {
		h.authz = authz.NewDefault(h.cfg)
	}
	return h.authz
}

func (h *AliasesHandler) resolveDomainNameIfNeeded(ctx context.Context, domainID int) string {
	if domainID <= 0 || h.cfg == nil || (len(h.cfg.Authz.MultiDomainAdmins) == 0 && len(h.cfg.Authz.Rules) == 0) {
		return ""
	}
	if d, err := h.store.GetDomainByID(ctx, domainID); err == nil {
		return d.Name
	}
	return ""
}

// AliasView is a struct tailored for the aliases.html template.
type AliasView struct {
	ID         int
	DomainID   int
	LocalPart  string
	DomainName string
	Goto       string
	IsActive   bool
	CanEdit    bool
	CanDelete  bool
}

// Aliases handles the request for the aliases list page.
func (h *AliasesHandler) Aliases(w http.ResponseWriter, r *http.Request) {
	user, ok := session.GetUserFromContext(r.Context())
	if !ok {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}

	az := h.authorizer()
	canListAll := az.Can(user, authz.ActionAliasListAll, authz.Resource{Type: "alias"})
	canList := canListAll || az.Can(user, authz.ActionAliasList, authz.Resource{Type: "alias"})
	if !canList {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}

	domainFilter := ""
	searchQuery := strings.TrimSpace(r.URL.Query().Get("q"))
	filter := store.AliasListFilter{Search: searchQuery}

	switch {
	case canListAll:
		domainFilter = strings.TrimSpace(r.URL.Query().Get("domain"))
		filter.DomainName = domainFilter
	case az.HasExtraManagedDomains(user):
		domainFilter = strings.TrimSpace(r.URL.Query().Get("domain"))
		filter.DomainNames = filterManagedDomainSelection(az.ManagedDomains(user), domainFilter)
	case user.IsDomainAdmin:
		domainID := user.DomainID
		filter.DomainID = &domainID
	default:
		filter.GotoEmail = user.Email
	}

	totalCount, err := h.store.CountAliases(r.Context(), filter)
	if err != nil {
		log.Printf("Error counting aliases: %v", err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}

	page, perPage := parsePagination(r, 25)
	pagination := newPagination(page, perPage, totalCount, "/aliases", r.URL.Query())
	filter.Limit = pagination.PerPage
	filter.Offset = pagination.Offset

	items, err := h.store.ListAliases(r.Context(), filter)
	if err != nil {
		log.Printf("Error fetching aliases: %v", err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}

	var aliases []AliasView
	for _, item := range items {
		res := authz.Resource{Type: "alias", ID: item.ID, DomainID: item.DomainID, Domain: item.DomainName}
		aliases = append(aliases, AliasView{
			ID:         item.ID,
			DomainID:   item.DomainID,
			LocalPart:  item.LocalPart,
			DomainName: item.DomainName,
			Goto:       item.Goto,
			IsActive:   item.IsActive,
			CanEdit:    az.Can(user, authz.ActionAliasEdit, res),
			CanDelete:  az.Can(user, authz.ActionAliasDelete, res),
		})
	}

	var filterDomains []model.Domain
	if canListAll {
		filterDomains, _ = fetchManagedDomainsForUser(r.Context(), h.store, az, true)
	} else if az.HasExtraManagedDomains(user) {
		filterDomains, _ = fetchManagedDomainsForUser(r.Context(), h.store, az, false)
	}

	data := map[string]any{
		"Title":          trMsg(r, h.cfg, "aliases.title"),
		"ActiveNav":      "aliases",
		"Aliases":        aliases,
		"FilterDomains":  filterDomains,
		"SearchQuery":    searchQuery,
		"DomainFilter":   domainFilter,
		"ClearDomainURL": buildClearFilterURL("/aliases", r.URL.Query(), "domain"),
		"Pagination":     pagination,
	}

	h.render.Render(w, r, "aliases.html", data)
}

func (h *AliasesHandler) renderAliasForm(w http.ResponseWriter, r *http.Request, title string, alias model.Alias, formErr error) {
	user, _ := session.GetUserFromContext(r.Context())
	az := h.authorizer()
	allowAll := user.IsSiteAdmin || az.Can(user, authz.ActionAliasListAll, authz.Resource{Type: "alias"})
	domains, err := fetchManagedDomainsForUser(r.Context(), h.store, az, allowAll)
	if err != nil {
		log.Printf("Error fetching domains for form: %v", err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}

	domainName := domainNameFromList(domains, alias.DomainID)

	data := map[string]any{
		"Title":      title,
		"ActiveNav":  "aliases",
		"Alias":      alias,
		"DomainName": domainName,
		"Domains":    domains,
		"Error":      formErr,
	}
	h.render.Render(w, r, "alias_form.html", data)
}

// CreateAlias handles the creation of a new alias.
func (h *AliasesHandler) CreateAlias(w http.ResponseWriter, r *http.Request) {
	user, ok := session.GetUserFromContext(r.Context())
	if !ok {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}
	az := h.authorizer()
	if !az.Can(user, authz.ActionAliasCreate, authz.Resource{Type: "alias"}) {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}

	if r.Method == http.MethodPost {
		h.handleCreateAliasPost(w, r)
		return
	}
	defaultDomainID := 0
	if !user.IsSiteAdmin && user.IsDomainAdmin && !az.HasExtraManagedDomains(user) {
		defaultDomainID = user.DomainID
	}
	h.handleCreateAliasGet(w, r, model.Alias{DomainID: defaultDomainID, IsActive: true}, nil)
}

func (h *AliasesHandler) handleCreateAliasGet(w http.ResponseWriter, r *http.Request, alias model.Alias, formErr error) {
	h.renderAliasForm(w, r, trMsg(r, h.cfg, "aliases.create_btn"), alias, formErr)
}

func (h *AliasesHandler) handleCreateAliasPost(w http.ResponseWriter, r *http.Request) {
	user, ok := session.GetUserFromContext(r.Context())
	if !ok {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}
	az := h.authorizer()
	if !az.Can(user, authz.ActionAliasCreate, authz.Resource{Type: "alias"}) {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}

	if err := r.ParseForm(); err != nil {
		http.Error(w, "Error parsing form", http.StatusBadRequest)
		return
	}

	domainID, _ := strconv.Atoi(r.FormValue("domain_id"))
	localPart := strings.TrimSpace(r.FormValue("local_part"))
	gotoAddr := strings.TrimSpace(r.FormValue("goto"))
	isActive := r.FormValue("is_active") == "on"

	if domainID > 0 {
		targetRes := authz.Resource{Type: "alias", DomainID: domainID, Domain: h.resolveDomainNameIfNeeded(r.Context(), domainID)}
		if !az.Can(user, authz.ActionAliasCreate, targetRes) {
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
	} else if !user.IsSiteAdmin && user.IsDomainAdmin && !az.HasExtraManagedDomains(user) {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}

	submitted := model.Alias{
		DomainID:  domainID,
		LocalPart: localPart,
		Goto:      gotoAddr,
		IsActive:  isActive,
	}

	if localPart == "" || gotoAddr == "" || domainID < 1 {
		h.handleCreateAliasGet(w, r, submitted, trErr(r, h.cfg, "aliases.err_required"))
		return
	}

	newID, err := h.store.CreateAlias(r.Context(), domainID, localPart, gotoAddr, isActive)
	if err != nil {
		log.Printf("Error creating alias: %v", err)
		if isDuplicateEntryError(err) {
			h.handleCreateAliasGet(w, r, submitted, trErr(r, h.cfg, "aliases.err_dup", localPart))
			return
		}
		h.handleCreateAliasGet(w, r, submitted, trErr(r, h.cfg, "aliases.err_create_failed"))
		return
	}

	if newAlias, err := h.store.GetAliasByID(r.Context(), newID); err == nil {
		h.logger.Log(r.Context(), "create_alias", "alias", newID, nil, newAlias)
	}

	view.SetFlash(w, "success", trMsg(r, h.cfg, "aliases.flash_created", localPart))
	http.Redirect(w, r, "/aliases", http.StatusSeeOther)
}

// EditAlias handles GET requests to show the form and POST requests to update an alias.
func (h *AliasesHandler) EditAlias(w http.ResponseWriter, r *http.Request) {
	idStr := r.PathValue("id")
	if idStr == "" {
		http.NotFound(w, r)
		return
	}

	id, err := strconv.Atoi(idStr)
	if err != nil {
		http.Error(w, "Invalid alias ID", http.StatusBadRequest)
		return
	}

	if r.Method == http.MethodPost {
		h.handleUpdateAliasPost(w, r, id)
		return
	}
	h.handleEditAliasGet(w, r, id, nil)
}

func (h *AliasesHandler) handleEditAliasGet(w http.ResponseWriter, r *http.Request, id int, formErr error) {
	user, ok := session.GetUserFromContext(r.Context())
	if !ok {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}

	az := h.authorizer()
	hasCustom := az.HasExtraManagedDomains(user) || len(az.CustomRoles(user)) > 0 || (h.cfg != nil && len(h.cfg.Authz.Rules) > 0)

	var domainIDFilter *int
	switch {
	case user.IsSiteAdmin || hasCustom:
		// Unfiltered lookup; CEL evaluates alias domain below.
	case user.IsDomainAdmin:
		domainID := user.DomainID
		domainIDFilter = &domainID
	default:
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}

	alias, domainName, err := h.store.GetAliasWithDomain(r.Context(), id, domainIDFilter)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			http.NotFound(w, r)
			return
		}
		log.Printf("Error fetching alias for edit: %v", err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}

	if !az.Can(user, authz.ActionAliasEdit, authz.Resource{Type: "alias", ID: alias.ID, DomainID: alias.DomainID, Domain: domainName}) {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}

	allowAll := user.IsSiteAdmin || az.Can(user, authz.ActionAliasListAll, authz.Resource{Type: "alias"})
	domains, err := fetchManagedDomainsForUser(r.Context(), h.store, az, allowAll)
	if err != nil {
		log.Printf("Error fetching domains for form: %v", err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}

	data := map[string]any{
		"Title":      trMsg(r, h.cfg, "aliases.manage_title"),
		"ActiveNav":  "aliases",
		"Alias":      alias,
		"DomainName": domainName,
		"Domains":    domains,
		"Error":      formErr,
	}
	h.render.Render(w, r, "alias_form.html", data)
}

func (h *AliasesHandler) handleUpdateAliasPost(w http.ResponseWriter, r *http.Request, id int) {
	user, ok := session.GetUserFromContext(r.Context())
	if !ok {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}
	az := h.authorizer()
	hasCustom := az.HasExtraManagedDomains(user) || len(az.CustomRoles(user)) > 0 || (h.cfg != nil && len(h.cfg.Authz.Rules) > 0)
	if !user.IsSiteAdmin && !user.IsDomainAdmin && !hasCustom {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}

	if err := r.ParseForm(); err != nil {
		http.Error(w, "Error parsing form", http.StatusBadRequest)
		return
	}

	oldAlias, err := h.store.GetAliasByID(r.Context(), id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			http.NotFound(w, r)
			return
		}
		log.Printf("Error fetching alias %d for update: %v", id, err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}

	oldRes := authz.Resource{
		Type:     "alias",
		ID:       oldAlias.ID,
		DomainID: oldAlias.DomainID,
		Domain:   h.resolveDomainNameIfNeeded(r.Context(), oldAlias.DomainID),
	}
	if !az.Can(user, authz.ActionAliasEdit, oldRes) {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}

	domainID, _ := strconv.Atoi(r.FormValue("domain_id"))
	localPart := strings.TrimSpace(r.FormValue("local_part"))
	gotoAddr := strings.TrimSpace(r.FormValue("goto"))
	isActive := r.FormValue("is_active") == "on"

	if domainID != oldAlias.DomainID {
		newRes := authz.Resource{
			Type:     "alias",
			DomainID: domainID,
			Domain:   h.resolveDomainNameIfNeeded(r.Context(), domainID),
		}
		if !az.Can(user, authz.ActionAliasCreate, newRes) {
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
	}

	submitted := model.Alias{
		ID:        id,
		DomainID:  domainID,
		LocalPart: localPart,
		Goto:      gotoAddr,
		IsActive:  isActive,
	}

	if localPart == "" || gotoAddr == "" || domainID == 0 {
		h.renderAliasForm(w, r, trMsg(r, h.cfg, "aliases.manage_title"), submitted, trErr(r, h.cfg, "aliases.err_required"))
		return
	}

	if err := h.store.UpdateAlias(r.Context(), id, domainID, localPart, gotoAddr, isActive); err != nil {
		log.Printf("Error updating alias %d: %v", id, err)
		if isDuplicateEntryError(err) {
			h.renderAliasForm(w, r, trMsg(r, h.cfg, "aliases.manage_title"), submitted, trErr(r, h.cfg, "aliases.err_dup", localPart))
			return
		}
		h.renderAliasForm(w, r, trMsg(r, h.cfg, "aliases.manage_title"), submitted, trErr(r, h.cfg, "aliases.err_update_failed"))
		return
	}

	if newAlias, err := h.store.GetAliasByID(r.Context(), id); err == nil {
		h.logger.Log(r.Context(), "update_alias", "alias", id, oldAlias, newAlias)
	}

	view.SetFlash(w, "success", trMsg(r, h.cfg, "aliases.flash_updated", localPart))
	http.Redirect(w, r, "/aliases", http.StatusSeeOther)
}

// DeleteAlias handles the deletion of an alias.
func (h *AliasesHandler) DeleteAlias(w http.ResponseWriter, r *http.Request) {
	user, ok := session.GetUserFromContext(r.Context())
	if !ok {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}

	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}

	az := h.authorizer()
	hasCustom := az.HasExtraManagedDomains(user) || len(az.CustomRoles(user)) > 0 || (h.cfg != nil && len(h.cfg.Authz.Rules) > 0)
	if !user.IsSiteAdmin && !user.IsDomainAdmin && !hasCustom {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}

	idStr := r.PathValue("id")
	if idStr == "" {
		http.NotFound(w, r)
		return
	}
	id, err := strconv.Atoi(idStr)
	if err != nil {
		http.Error(w, "Invalid alias ID", http.StatusBadRequest)
		return
	}

	oldAlias, err := h.store.GetAliasByID(r.Context(), id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			http.NotFound(w, r)
			return
		}
		log.Printf("Error fetching alias %d for delete: %v", id, err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}

	res := authz.Resource{
		Type:     "alias",
		ID:       oldAlias.ID,
		DomainID: oldAlias.DomainID,
		Domain:   h.resolveDomainNameIfNeeded(r.Context(), oldAlias.DomainID),
	}
	if !az.Can(user, authz.ActionAliasDelete, res) {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}

	if err := h.store.DeleteAlias(r.Context(), id); err != nil {
		log.Printf("Error deleting alias %d: %v", id, err)
		view.SetFlash(w, "error", trMsg(r, h.cfg, "aliases.err_delete_failed"))
		http.Redirect(w, r, "/aliases", http.StatusSeeOther)
		return
	}

	h.logger.Log(r.Context(), "delete_alias", "alias", id, oldAlias, nil)

	view.SetFlash(w, "success", trMsg(r, h.cfg, "aliases.flash_deleted", oldAlias.LocalPart))
	http.Redirect(w, r, "/aliases", http.StatusSeeOther)
}
