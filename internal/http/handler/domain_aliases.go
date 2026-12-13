package handler

import (
	"context"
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

// DomainAliasView is a struct for displaying a domain alias in the template.
type DomainAliasView struct {
	ID             int
	AliasName      string
	TargetDomain   string
	TargetDomainID int
	IsActive       bool
	CanEdit        bool
	CanDelete      bool
}

// DomainAliasesHandler holds dependencies for the handler.
type DomainAliasesHandler struct {
	cfg    *config.Config
	store  store.Store
	render *view.TemplateRenderer
	logger *auditlog.Logger
	authz  *authz.Engine
}

// NewDomainAliasesHandler creates a new handler instance.
func NewDomainAliasesHandler(cfg *config.Config, st store.Store, render *view.TemplateRenderer, logger *auditlog.Logger) *DomainAliasesHandler {
	return &DomainAliasesHandler{
		cfg:    cfg,
		store:  st,
		render: render,
		logger: logger,
		authz:  authz.NewDefault(cfg),
	}
}

// WithAuthorizer attaches a shared CEL policy engine to the handler.
func (h *DomainAliasesHandler) WithAuthorizer(az *authz.Engine) *DomainAliasesHandler {
	if az != nil {
		h.authz = az
	}
	return h
}

func (h *DomainAliasesHandler) authorizer() *authz.Engine {
	if h.authz == nil {
		h.authz = authz.NewDefault(h.cfg)
	}
	return h.authz
}

func (h *DomainAliasesHandler) resolveDomainNameIfNeeded(ctx context.Context, domainID int) string {
	if domainID <= 0 || h.cfg == nil || (len(h.cfg.Authz.MultiDomainAdmins) == 0 && len(h.cfg.Authz.Rules) == 0) {
		return ""
	}
	if d, err := h.store.GetDomainByID(ctx, domainID); err == nil {
		return d.Name
	}
	return ""
}

// List shows all domain aliases, filtered by CEL permissions.
func (h *DomainAliasesHandler) List(w http.ResponseWriter, r *http.Request) {
	user, ok := session.GetUserFromContext(r.Context())
	if !ok {
		log.Printf("Unauthorized access attempt to domain aliases page")
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}

	az := h.authorizer()
	canListAll := az.Can(user, authz.ActionDomainAliasListAll, authz.Resource{Type: "domain_alias"})
	canList := canListAll || az.Can(user, authz.ActionDomainAliasList, authz.Resource{Type: "domain_alias"})
	if !canList {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}

	targetDomainFilter := ""
	searchQuery := strings.TrimSpace(r.URL.Query().Get("q"))
	filter := store.DomainAliasListFilter{Search: searchQuery}

	switch {
	case canListAll:
		targetDomainFilter = strings.TrimSpace(r.URL.Query().Get("target_domain"))
		filter.TargetDomainName = targetDomainFilter
	case az.HasExtraManagedDomains(user):
		targetDomainFilter = strings.TrimSpace(r.URL.Query().Get("target_domain"))
		filter.DomainNames = filterManagedDomainSelection(az.ManagedDomains(user), targetDomainFilter)
	default:
		domainID := user.DomainID
		filter.DomainID = &domainID
	}

	items, err := h.store.ListDomainAliases(r.Context(), filter)
	if err != nil {
		log.Printf("Error querying domain aliases: %v", err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}

	var domainAliases []DomainAliasView
	for _, item := range items {
		res := authz.Resource{Type: "domain_alias", ID: item.ID, DomainID: item.TargetDomainID, Domain: item.TargetDomain}
		domainAliases = append(domainAliases, DomainAliasView{
			ID:             item.ID,
			AliasName:      item.AliasName,
			TargetDomain:   item.TargetDomain,
			TargetDomainID: item.TargetDomainID,
			IsActive:       item.IsActive,
			CanEdit:        az.Can(user, authz.ActionDomainAliasEdit, res),
			CanDelete:      az.Can(user, authz.ActionDomainAliasDelete, res),
		})
	}

	var filterDomains []model.Domain
	if canListAll {
		filterDomains, _ = fetchManagedDomainsForUser(r.Context(), h.store, az, true)
	} else if az.HasExtraManagedDomains(user) {
		filterDomains, _ = fetchManagedDomainsForUser(r.Context(), h.store, az, false)
	}

	showFilterBar := canListAll || user.IsDomainAdmin || az.HasExtraManagedDomains(user)

	data := map[string]any{
		"Title":          trMsg(r, h.cfg, "domain_aliases.title"),
		"ActiveNav":      "domain-aliases",
		"DomainAliases":  domainAliases,
		"FilterDomains":  filterDomains,
		"ShowFilterBar":  showFilterBar,
		"SearchQuery":    searchQuery,
		"DomainFilter":   targetDomainFilter,
		"ClearDomainURL": buildClearFilterURL("/domain-aliases", r.URL.Query(), "target_domain"),
	}
	h.render.Render(w, r, "domain_aliases.html", data)
}

func (h *DomainAliasesHandler) renderForm(w http.ResponseWriter, r *http.Request, daView DomainAliasView, formErr error) {
	user, ok := session.GetUserFromContext(r.Context())
	if !ok {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}
	az := h.authorizer()
	allowAll := user.IsSiteAdmin || az.Can(user, authz.ActionDomainAliasListAll, authz.Resource{Type: "domain_alias"})

	domains, err := fetchManagedDomainsForUser(r.Context(), h.store, az, allowAll)
	if err != nil {
		http.Error(w, "Failed to fetch domains", http.StatusInternalServerError)
		return
	}

	data := map[string]any{
		"Title":       trMsg(r, h.cfg, "domain_aliases.manage_title"),
		"ActiveNav":   "domain-aliases",
		"DomainAlias": daView,
		"Domains":     domains,
		"Error":       formErr,
	}
	h.render.Render(w, r, "domain_alias_form.html", data)
}

func (h *DomainAliasesHandler) Create(w http.ResponseWriter, r *http.Request) {
	user, ok := session.GetUserFromContext(r.Context())
	if !ok {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}
	az := h.authorizer()
	if !az.Can(user, authz.ActionDomainAliasCreate, authz.Resource{Type: "domain_alias"}) {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}

	if r.Method == http.MethodPost {
		h.handleCreatePost(w, r)
		return
	}
	defaultDomainID := 0
	if !user.IsSiteAdmin && user.IsDomainAdmin && !az.HasExtraManagedDomains(user) {
		defaultDomainID = user.DomainID
	}
	h.renderForm(w, r, DomainAliasView{TargetDomainID: defaultDomainID, IsActive: true}, nil)
}

func (h *DomainAliasesHandler) handleCreatePost(w http.ResponseWriter, r *http.Request) {
	user, ok := session.GetUserFromContext(r.Context())
	if !ok {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}
	az := h.authorizer()
	if !az.Can(user, authz.ActionDomainAliasCreate, authz.Resource{Type: "domain_alias"}) {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}

	if err := r.ParseForm(); err != nil {
		http.Error(w, "Error parsing form", http.StatusBadRequest)
		return
	}

	aliasName := strings.TrimSpace(r.FormValue("name"))
	targetDomainID, _ := strconv.Atoi(r.FormValue("domain_id"))
	isActive := r.FormValue("is_active") == "on"

	if targetDomainID > 0 {
		targetRes := authz.Resource{
			Type:     "domain_alias",
			DomainID: targetDomainID,
			Domain:   h.resolveDomainNameIfNeeded(r.Context(), targetDomainID),
		}
		if !az.Can(user, authz.ActionDomainAliasCreate, targetRes) {
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
	} else if !user.IsSiteAdmin && user.IsDomainAdmin && !az.HasExtraManagedDomains(user) {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}

	submitted := DomainAliasView{AliasName: aliasName, TargetDomainID: targetDomainID, IsActive: isActive}

	if aliasName == "" || targetDomainID == 0 {
		h.renderForm(w, r, submitted, trErr(r, h.cfg, "domain_aliases.err_required"))
		return
	}
	if err := model.ValidateDomainName(aliasName); err != nil {
		h.renderForm(w, r, submitted, err)
		return
	}

	newID, err := h.store.CreateDomainAlias(r.Context(), aliasName, targetDomainID, isActive)
	if err != nil {
		if isDuplicateEntryError(err) {
			h.renderForm(w, r, submitted, trErr(r, h.cfg, "domain_aliases.err_dup", aliasName))
			return
		}
		h.renderForm(w, r, submitted, trErr(r, h.cfg, "domain_aliases.err_create_failed"))
		return
	}

	if newDa, err := h.store.GetDomainAliasByID(r.Context(), newID); err == nil {
		h.logger.Log(r.Context(), "create_domain_alias", "domain_alias", newID, nil, newDa)
	}

	view.SetFlash(w, "success", trMsg(r, h.cfg, "domain_aliases.flash_created", aliasName))
	http.Redirect(w, r, "/domain-aliases", http.StatusSeeOther)
}

func (h *DomainAliasesHandler) Edit(w http.ResponseWriter, r *http.Request) {
	idStr := r.PathValue("id")
	if idStr == "" {
		http.NotFound(w, r)
		return
	}
	id, err := strconv.Atoi(idStr)
	if err != nil {
		http.Error(w, "Invalid domain alias ID", http.StatusBadRequest)
		return
	}

	if r.Method == http.MethodPost {
		h.handleEditPost(w, r, id)
		return
	}
	h.handleEditGet(w, r, id)
}

func (h *DomainAliasesHandler) handleEditGet(w http.ResponseWriter, r *http.Request, id int) {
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

	da, err := h.store.GetDomainAliasByID(r.Context(), id)
	if err != nil {
		http.NotFound(w, r)
		return
	}

	res := authz.Resource{
		Type:     "domain_alias",
		ID:       da.ID,
		DomainID: da.DomainID,
		Domain:   h.resolveDomainNameIfNeeded(r.Context(), da.DomainID),
	}
	if !az.Can(user, authz.ActionDomainAliasEdit, res) {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}

	daView := DomainAliasView{
		ID:             da.ID,
		AliasName:      da.Name,
		TargetDomainID: da.DomainID,
		IsActive:       da.IsActive,
	}
	h.renderForm(w, r, daView, nil)
}

func (h *DomainAliasesHandler) handleEditPost(w http.ResponseWriter, r *http.Request, id int) {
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

	oldDa, err := h.store.GetDomainAliasByID(r.Context(), id)
	if err != nil {
		http.NotFound(w, r)
		return
	}

	oldRes := authz.Resource{
		Type:     "domain_alias",
		ID:       oldDa.ID,
		DomainID: oldDa.DomainID,
		Domain:   h.resolveDomainNameIfNeeded(r.Context(), oldDa.DomainID),
	}
	if !az.Can(user, authz.ActionDomainAliasEdit, oldRes) {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}

	if err := r.ParseForm(); err != nil {
		http.Error(w, "Error parsing form", http.StatusBadRequest)
		return
	}

	aliasName := strings.TrimSpace(r.FormValue("name"))
	targetDomainID, _ := strconv.Atoi(r.FormValue("domain_id"))
	isActive := r.FormValue("is_active") == "on"

	if targetDomainID != oldDa.DomainID {
		newRes := authz.Resource{
			Type:     "domain_alias",
			DomainID: targetDomainID,
			Domain:   h.resolveDomainNameIfNeeded(r.Context(), targetDomainID),
		}
		if !az.Can(user, authz.ActionDomainAliasCreate, newRes) {
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
	}

	submitted := DomainAliasView{ID: id, AliasName: aliasName, TargetDomainID: targetDomainID, IsActive: isActive}

	if aliasName == "" || targetDomainID == 0 {
		h.renderForm(w, r, submitted, trErr(r, h.cfg, "domain_aliases.err_required"))
		return
	}
	if err := model.ValidateDomainName(aliasName); err != nil {
		h.renderForm(w, r, submitted, err)
		return
	}

	if err := h.store.UpdateDomainAlias(r.Context(), id, aliasName, targetDomainID, isActive); err != nil {
		if isDuplicateEntryError(err) {
			h.renderForm(w, r, submitted, trErr(r, h.cfg, "domain_aliases.err_dup", aliasName))
			return
		}
		h.renderForm(w, r, submitted, trErr(r, h.cfg, "domain_aliases.err_update_failed"))
		return
	}

	if newDa, err := h.store.GetDomainAliasByID(r.Context(), id); err == nil {
		h.logger.Log(r.Context(), "update_domain_alias", "domain_alias", id, oldDa, newDa)
	}

	view.SetFlash(w, "success", trMsg(r, h.cfg, "domain_aliases.flash_updated", aliasName))
	http.Redirect(w, r, "/domain-aliases", http.StatusSeeOther)
}

func (h *DomainAliasesHandler) Delete(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}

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

	idStr := r.PathValue("id")
	if idStr == "" {
		http.NotFound(w, r)
		return
	}
	id, err := strconv.Atoi(idStr)
	if err != nil {
		http.Error(w, "Invalid domain alias ID", http.StatusBadRequest)
		return
	}

	oldDa, err := h.store.GetDomainAliasByID(r.Context(), id)
	if err != nil {
		http.NotFound(w, r)
		return
	}

	res := authz.Resource{
		Type:     "domain_alias",
		ID:       oldDa.ID,
		DomainID: oldDa.DomainID,
		Domain:   h.resolveDomainNameIfNeeded(r.Context(), oldDa.DomainID),
	}
	if !az.Can(user, authz.ActionDomainAliasDelete, res) {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}

	if err := h.store.DeleteDomainAlias(r.Context(), id); err != nil {
		view.SetFlash(w, "error", trMsg(r, h.cfg, "domain_aliases.err_delete_failed"))
		http.Redirect(w, r, "/domain-aliases", http.StatusSeeOther)
		return
	}

	h.logger.Log(r.Context(), "delete_domain_alias", "domain_alias", id, oldDa, nil)

	view.SetFlash(w, "success", trMsg(r, h.cfg, "domain_aliases.flash_deleted", oldDa.Name))
	http.Redirect(w, r, "/domain-aliases", http.StatusSeeOther)
}
