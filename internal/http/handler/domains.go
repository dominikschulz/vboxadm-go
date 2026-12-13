package handler

import (
	"context"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/dominikschulz/vboxadm-go/internal/auditlog"
	"github.com/dominikschulz/vboxadm-go/internal/authz"
	"github.com/dominikschulz/vboxadm-go/internal/config"
	"github.com/dominikschulz/vboxadm-go/internal/dnshealth"
	"github.com/dominikschulz/vboxadm-go/internal/iputil"
	"github.com/dominikschulz/vboxadm-go/internal/model"
	"github.com/dominikschulz/vboxadm-go/internal/ratelimit"
	"github.com/dominikschulz/vboxadm-go/internal/session"
	"github.com/dominikschulz/vboxadm-go/internal/store"
	"github.com/dominikschulz/vboxadm-go/internal/view"
)

// DomainsHandler holds the dependencies for the domain handlers.
type DomainsHandler struct {
	cfg        *config.Config
	store      store.Store
	render     *view.TemplateRenderer
	logger     *auditlog.Logger
	authz      *authz.Engine
	dnsChecker *dnshealth.Checker
	dnsLimiter *ratelimit.Tracker
}

// NewDomainsHandler creates a new handler with its dependencies.
func NewDomainsHandler(cfg *config.Config, st store.Store, render *view.TemplateRenderer, logger *auditlog.Logger) *DomainsHandler {
	return &DomainsHandler{
		cfg:        cfg,
		store:      st,
		render:     render,
		logger:     logger,
		authz:      authz.NewDefault(cfg),
		dnsChecker: dnshealth.NewChecker(),
		dnsLimiter: ratelimit.New(ratelimit.Options{
			MaxIPEntries:      1000,
			MaxAccountEntries: 1000,
			IPRateEvery:       6 * time.Second,
			IPBurst:           10,
			AccountRateEvery:  6 * time.Second,
			AccountBurst:      10,
		}),
	}
}

// WithDNSChecker overrides the DNS security checker (primarily for deterministic tests).
func (h *DomainsHandler) WithDNSChecker(c *dnshealth.Checker) *DomainsHandler {
	if c != nil {
		h.dnsChecker = c
	}
	return h
}

// WithAuthorizer attaches a shared CEL policy engine to the handler.
func (h *DomainsHandler) WithAuthorizer(az *authz.Engine) *DomainsHandler {
	if az != nil {
		h.authz = az
	}
	return h
}

func (h *DomainsHandler) authorizer() *authz.Engine {
	if h.authz == nil {
		h.authz = authz.NewDefault(h.cfg)
	}
	return h.authz
}

// DomainView is a struct tailored for the domains.html template.
type DomainView struct {
	ID               int
	Name             string
	IsActive         bool
	IsRelayDomain    bool
	Require2FA       bool
	MailboxCount     int
	AliasCount       int
	DomainAliasCount int
	CanEdit          bool
	CanDelete        bool
}

func (h *DomainsHandler) duplicateDomainError(ctx context.Context, r *http.Request, domainName string) error {
	softDeletedCount, err := h.store.CountSoftDeletedDomainByName(ctx, domainName)
	if err == nil && softDeletedCount > 0 {
		return trErr(r, h.cfg, "domains.err_dup_soft_deleted", domainName)
	}
	return trErr(r, h.cfg, "domains.err_dup", domainName)
}

// Domains handles the request for the domains list page.
func (h *DomainsHandler) Domains(w http.ResponseWriter, r *http.Request) {
	user, ok := session.GetUserFromContext(r.Context())
	if !ok {
		log.Printf("Unauthorized access attempt to domains page")
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}

	az := h.authorizer()
	canListAll := az.Can(user, authz.ActionDomainListAll, authz.Resource{Type: "domain"})
	canList := canListAll || az.Can(user, authz.ActionDomainList, authz.Resource{Type: "domain"})
	if !canList {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}

	domainFilter := ""
	searchQuery := strings.TrimSpace(r.URL.Query().Get("q"))
	filter := store.DomainListFilter{Search: searchQuery}

	switch {
	case canListAll:
		domainFilter = strings.TrimSpace(r.URL.Query().Get("domain"))
		filter.DomainName = domainFilter
	case az.HasExtraManagedDomains(user):
		domainFilter = strings.TrimSpace(r.URL.Query().Get("domain"))
		filter.DomainNames = filterManagedDomainSelection(az.ManagedDomains(user), domainFilter)
	default:
		domainID := user.DomainID
		filter.DomainID = &domainID
	}

	summaries, err := h.store.ListDomainSummaries(r.Context(), filter)
	if err != nil {
		log.Printf("Error querying domains: %v", err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}

	var req2FAMap map[int]bool
	if len(summaries) > 0 {
		ids := make([]int, 0, len(summaries))
		for _, s := range summaries {
			ids = append(ids, s.ID)
		}
		req2FAMap, _ = h.store.ListDomainsRequire2FA(r.Context(), ids)
	}

	var domains []DomainView
	for _, s := range summaries {
		res := authz.Resource{Type: "domain", ID: s.ID, DomainID: s.ID, Domain: s.Name}
		d := DomainView{
			ID:               s.ID,
			Name:             s.Name,
			IsActive:         s.IsActive,
			IsRelayDomain:    s.IsRelayDomain,
			Require2FA:       req2FAMap[s.ID],
			MailboxCount:     s.MailboxCount,
			AliasCount:       s.AliasCount,
			DomainAliasCount: s.DomainAliasCount,
			CanEdit:          az.Can(user, authz.ActionDomainEdit, res),
			CanDelete:        az.Can(user, authz.ActionDomainDelete, res),
		}
		domains = append(domains, d)
	}

	var filterDomains []model.Domain
	if canListAll {
		if domainFilter == "" && searchQuery == "" {
			for _, d := range domains {
				filterDomains = append(filterDomains, model.Domain{ID: d.ID, Name: d.Name})
			}
		} else {
			filterDomains, _ = fetchManagedDomainsForUser(r.Context(), h.store, az, true)
		}
	} else if az.HasExtraManagedDomains(user) {
		filterDomains, _ = fetchManagedDomainsForUser(r.Context(), h.store, az, false)
	}

	data := map[string]any{
		"Title":          trMsg(r, h.cfg, "domains.title"),
		"ActiveNav":      "domains",
		"Domains":        domains,
		"FilterDomains":  filterDomains,
		"SearchQuery":    searchQuery,
		"DomainFilter":   domainFilter,
		"ClearDomainURL": buildClearFilterURL("/domains", r.URL.Query(), "domain"),
		"IsSiteAdmin":    user.IsSiteAdmin,
	}
	h.render.Render(w, r, "domains.html", data)
}

// CreateDomain handles GET requests to show the form and POST requests to create a new domain.
func (h *DomainsHandler) CreateDomain(w http.ResponseWriter, r *http.Request) {
	user, ok := session.GetUserFromContext(r.Context())
	if !ok {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}
	if !h.authorizer().Can(user, authz.ActionDomainCreate, authz.Resource{Type: "domain"}) {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}

	if r.Method == http.MethodPost {
		h.handleCreateDomainPost(w, r)
		return
	}
	h.handleCreateDomainGet(w, r, model.Domain{IsActive: true}, nil)
}

func (h *DomainsHandler) handleCreateDomainGet(w http.ResponseWriter, r *http.Request, domain model.Domain, formErr error) {
	user, _ := session.GetUserFromContext(r.Context())
	data := map[string]any{
		"Title":       trMsg(r, h.cfg, "domains.create_btn"),
		"ActiveNav":   "domains",
		"Domain":      domain,
		"IsSiteAdmin": user.IsSiteAdmin,
		"Error":       formErr,
	}
	h.render.Render(w, r, "domain_form.html", data)
}

func (h *DomainsHandler) handleCreateDomainPost(w http.ResponseWriter, r *http.Request) {
	user, ok := session.GetUserFromContext(r.Context())
	if !ok {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}
	if !h.authorizer().Can(user, authz.ActionDomainCreate, authz.Resource{Type: "domain"}) {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}

	if err := r.ParseForm(); err != nil {
		http.Error(w, "Error parsing form", http.StatusBadRequest)
		return
	}

	domainName := strings.TrimSpace(r.FormValue("name"))
	isActive := r.FormValue("is_active") == "on"
	isRelayDomain := r.FormValue("is_relay_domain") == "on"
	require2FA := user.IsSiteAdmin && r.FormValue("require_2fa") == "on"

	submitted := model.Domain{
		Name:          domainName,
		IsActive:      isActive,
		IsRelayDomain: isRelayDomain,
		Require2FA:    require2FA,
	}

	if domainName == "" {
		h.handleCreateDomainGet(w, r, submitted, trErr(r, h.cfg, "domains.err_name_required"))
		return
	}
	if err := model.ValidateDomainName(domainName); err != nil {
		h.handleCreateDomainGet(w, r, submitted, err)
		return
	}

	newID, err := h.store.CreateDomain(r.Context(), domainName, isActive, isRelayDomain)
	if err != nil {
		log.Printf("Error creating domain '%s': %v", domainName, err)
		if isDuplicateEntryError(err) {
			h.handleCreateDomainGet(w, r, submitted, h.duplicateDomainError(r.Context(), r, domainName))
			return
		}
		h.handleCreateDomainGet(w, r, submitted, trErr(r, h.cfg, "domains.err_create_failed"))
		return
	}
	if require2FA {
		_ = h.store.SetDomainRequire2FA(r.Context(), newID, true)
	}

	if newDomain, err := h.store.GetDomainByID(r.Context(), newID); err == nil {
		h.logger.Log(r.Context(), "create_domain", "domain", newID, nil, newDomain)
	}

	view.SetFlash(w, "success", trMsg(r, h.cfg, "domains.flash_created", domainName))
	http.Redirect(w, r, "/domains", http.StatusSeeOther)
}

func (h *DomainsHandler) checkDomainAction(r *http.Request, user session.SessionData, action string, id int) (model.Domain, bool, int) {
	az := h.authorizer()
	if az.Can(user, action, authz.Resource{Type: "domain", ID: id, DomainID: id}) {
		return model.Domain{}, true, 0
	}
	if !az.HasExtraManagedDomains(user) && len(az.CustomRoles(user)) == 0 && (h.cfg == nil || len(h.cfg.Authz.Rules) == 0) {
		return model.Domain{}, false, http.StatusForbidden
	}
	dom, err := h.store.GetDomainByID(r.Context(), id)
	if err != nil {
		return model.Domain{}, false, http.StatusNotFound
	}
	if !az.Can(user, action, authz.Resource{Type: "domain", ID: dom.ID, DomainID: dom.ID, Domain: dom.Name}) {
		return model.Domain{}, false, http.StatusForbidden
	}
	return dom, true, 0
}

// EditDomain handles GET requests to show the form and POST requests to update a domain.
func (h *DomainsHandler) EditDomain(w http.ResponseWriter, r *http.Request) {
	idStr := r.PathValue("id")
	if idStr == "" {
		http.NotFound(w, r)
		return
	}

	id, err := strconv.Atoi(idStr)
	if err != nil {
		http.Error(w, "Invalid domain ID", http.StatusBadRequest)
		return
	}

	user, ok := session.GetUserFromContext(r.Context())
	if !ok {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}

	loadedDomain, allowed, status := h.checkDomainAction(r, user, authz.ActionDomainEdit, id)
	if !allowed {
		if status == http.StatusNotFound {
			http.NotFound(w, r)
		} else {
			http.Error(w, "Forbidden", http.StatusForbidden)
		}
		return
	}

	if r.Method == http.MethodPost {
		h.handleUpdateDomainPost(w, r, id)
		return
	}
	if loadedDomain.ID != 0 {
		h.renderDomainForm(w, r, loadedDomain, nil)
		return
	}
	h.handleEditDomainGet(w, r, id, nil)
}

func (h *DomainsHandler) renderDomainForm(w http.ResponseWriter, r *http.Request, domain model.Domain, formErr error) {
	user, _ := session.GetUserFromContext(r.Context())
	if formErr == nil && domain.ID > 0 && user.IsSiteAdmin {
		if req2FA, err := h.store.GetDomainRequire2FA(r.Context(), domain.ID); err == nil {
			domain.Require2FA = req2FA
		}
	}
	data := map[string]any{
		"Title":       trMsg(r, h.cfg, "common.edit"),
		"ActiveNav":   "domains",
		"Domain":      domain,
		"IsSiteAdmin": user.IsSiteAdmin,
		"Error":       formErr,
	}
	h.render.Render(w, r, "domain_form.html", data)
}

func (h *DomainsHandler) handleEditDomainGet(w http.ResponseWriter, r *http.Request, id int, formErr error) {
	domain, err := h.store.GetDomainByID(r.Context(), id)
	if err != nil {
		log.Printf("Error fetching domain for edit: %v", err)
		http.NotFound(w, r)
		return
	}

	h.renderDomainForm(w, r, domain, formErr)
}

func (h *DomainsHandler) handleUpdateDomainPost(w http.ResponseWriter, r *http.Request, id int) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Error parsing form", http.StatusBadRequest)
		return
	}

	domainName := strings.TrimSpace(r.FormValue("name"))
	isActive := r.FormValue("is_active") == "on"
	isRelayDomain := r.FormValue("is_relay_domain") == "on"
	user, _ := session.GetUserFromContext(r.Context())
	require2FA := user.IsSiteAdmin && r.FormValue("require_2fa") == "on"

	submitted := model.Domain{
		ID:            id,
		Name:          domainName,
		IsActive:      isActive,
		IsRelayDomain: isRelayDomain,
		Require2FA:    require2FA,
	}

	if domainName == "" {
		h.renderDomainForm(w, r, submitted, trErr(r, h.cfg, "domains.err_name_required"))
		return
	}
	if err := model.ValidateDomainName(domainName); err != nil {
		h.renderDomainForm(w, r, submitted, err)
		return
	}

	oldDomain, err := h.store.GetDomainByID(r.Context(), id)
	if err != nil {
		http.NotFound(w, r)
		return
	}

	// Non-site-admins cannot rename a managed domain to a different domain name.
	if !user.IsSiteAdmin && !strings.EqualFold(domainName, oldDomain.Name) {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}

	if err := h.store.UpdateDomain(r.Context(), id, domainName, isActive, isRelayDomain); err != nil {
		log.Printf("Error updating domain %d: %v", id, err)
		if isDuplicateEntryError(err) {
			h.renderDomainForm(w, r, submitted, h.duplicateDomainError(r.Context(), r, domainName))
			return
		}
		h.renderDomainForm(w, r, submitted, trErr(r, h.cfg, "domains.err_update_failed"))
		return
	}
	if user.IsSiteAdmin && (r.Form.Has("require_2fa_present") || require2FA) {
		_ = h.store.SetDomainRequire2FA(r.Context(), id, require2FA)
	}

	if newDomain, err := h.store.GetDomainByID(r.Context(), id); err == nil {
		h.logger.Log(r.Context(), "update_domain", "domain", id, oldDomain, newDomain)
	}

	view.SetFlash(w, "success", trMsg(r, h.cfg, "domains.flash_updated", domainName))
	http.Redirect(w, r, "/domains", http.StatusSeeOther)
}

// DeleteDomain handles the soft-deletion of a domain.
func (h *DomainsHandler) DeleteDomain(w http.ResponseWriter, r *http.Request) {
	user, ok := session.GetUserFromContext(r.Context())
	if !ok {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}

	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}

	idStr := r.PathValue("id")
	if idStr == "" {
		http.NotFound(w, r)
		return
	}

	id, err := strconv.Atoi(idStr)
	if err != nil {
		http.Error(w, "Invalid domain ID", http.StatusBadRequest)
		return
	}

	loadedDomain, allowed, status := h.checkDomainAction(r, user, authz.ActionDomainDelete, id)
	if !allowed {
		if status == http.StatusNotFound {
			http.NotFound(w, r)
		} else {
			http.Error(w, "Forbidden", http.StatusForbidden)
		}
		return
	}

	oldDomain := loadedDomain
	if oldDomain.ID == 0 {
		oldDomain, err = h.store.GetDomainByID(r.Context(), id)
		if err != nil {
			http.NotFound(w, r)
			return
		}
	}

	if err := h.store.SoftDeleteDomain(r.Context(), id); err != nil {
		log.Printf("Error deleting domain %d: %v", id, err)
		view.SetFlash(w, "error", trMsg(r, h.cfg, "domains.err_delete_failed"))
		http.Redirect(w, r, "/domains", http.StatusSeeOther)
		return
	}

	h.logger.Log(r.Context(), "delete_domain", "domain", id, oldDomain, nil)

	view.SetFlash(w, "success", trMsg(r, h.cfg, "domains.flash_deleted", oldDomain.Name))
	http.Redirect(w, r, "/domains", http.StatusSeeOther)
}

// CheckDomainDNS handles admin-only GET /domains/dns-check/{id} requests, running bounded-timeout
// MX, SPF, DMARC, MTA-STS, TLS-RPT, and DANE/TLSA checks strictly against domains stored in the DB.
func (h *DomainsHandler) CheckDomainDNS(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	user, ok := session.GetUserFromContext(r.Context())
	if !ok {
		writeJSONError(w, http.StatusUnauthorized, "Unauthorized")
		return
	}

	id, err := strconv.Atoi(r.PathValue("id"))
	if err != nil || id <= 0 {
		writeJSONError(w, http.StatusBadRequest, "Invalid domain ID")
		return
	}

	// Only admins / domain managers authorized to edit the domain may invoke DNS checks.
	loadedDomain, allowed, status := h.checkDomainAction(r, user, authz.ActionDomainEdit, id)
	if !allowed {
		if status == http.StatusNotFound {
			writeJSONError(w, http.StatusNotFound, "Domain not found")
		} else {
			writeJSONError(w, http.StatusForbidden, "Forbidden")
		}
		return
	}

	if h.dnsLimiter != nil {
		if dec := h.dnsLimiter.Check(iputil.GetClientIP(r), user.Email, "dns_check"); !dec.Allowed {
			writeJSONError(w, http.StatusTooManyRequests, "Too many DNS checks; please try again shortly.")
			return
		}
	}

	domain := loadedDomain
	if domain.ID == 0 {
		domain, err = h.store.GetDomainByID(r.Context(), id)
		if err != nil {
			writeJSONError(w, http.StatusNotFound, "Domain not found")
			return
		}
	}

	checker := h.dnsChecker
	if checker == nil {
		checker = dnshealth.NewChecker()
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()

	report := checker.Check(ctx, domain.Name)
	writeJSONResponse(w, http.StatusOK, report)
}
