package handler

import (
	"log"
	"net/http"
	"strings"

	"github.com/dominikschulz/vboxadm-go/internal/auditlog"
	"github.com/dominikschulz/vboxadm-go/internal/authz"
	"github.com/dominikschulz/vboxadm-go/internal/config"
	"github.com/dominikschulz/vboxadm-go/internal/model"
	"github.com/dominikschulz/vboxadm-go/internal/session"
	"github.com/dominikschulz/vboxadm-go/internal/store"
	"github.com/dominikschulz/vboxadm-go/internal/view"
)

var validTLSPolicies = map[string]bool{
	"none":        true,
	"may":         true,
	"encrypt":     true,
	"dane":        true,
	"dane-only":   true,
	"fingerprint": true,
	"verify":      true,
	"secure":      true,
}

// TLSPolicyView wraps model.TLSPolicy with per-row CEL action flags.
type TLSPolicyView struct {
	model.TLSPolicy
	CanEdit   bool
	CanDelete bool
}

type TLSPolicyHandler struct {
	cfg    *config.Config
	store  store.Store
	render *view.TemplateRenderer
	logger *auditlog.Logger
	authz  *authz.Engine
}

func NewTLSPolicyHandler(st store.Store, render *view.TemplateRenderer, logger *auditlog.Logger) *TLSPolicyHandler {
	return &TLSPolicyHandler{
		store:  st,
		render: render,
		logger: logger,
		authz:  authz.NewDefault(nil),
	}
}

func (h *TLSPolicyHandler) WithConfig(cfg *config.Config) *TLSPolicyHandler {
	h.cfg = cfg
	return h
}

func (h *TLSPolicyHandler) WithAuthorizer(az *authz.Engine) *TLSPolicyHandler {
	if az != nil {
		h.authz = az
	}
	return h
}

func (h *TLSPolicyHandler) authorizer() *authz.Engine {
	if h.authz == nil {
		h.authz = authz.NewDefault(h.cfg)
	}
	return h.authz
}

func (h *TLSPolicyHandler) Policies(w http.ResponseWriter, r *http.Request) {
	user, ok := session.GetUserFromContext(r.Context())
	if !ok {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}

	az := h.authorizer()
	if !az.Can(user, authz.ActionTLSPolicyList, authz.Resource{Type: "tlspolicy"}) {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}

	searchQuery := strings.TrimSpace(r.URL.Query().Get("q"))
	policies, err := h.store.ListTLSPolicies(r.Context(), searchQuery)
	if err != nil {
		log.Printf("Error fetching tlspolicies: %v", err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}

	views := make([]TLSPolicyView, 0, len(policies))
	for _, p := range policies {
		res := authz.Resource{Type: "tlspolicy", Domain: p.Domain}
		views = append(views, TLSPolicyView{
			TLSPolicy: p,
			CanEdit:   az.Can(user, authz.ActionTLSPolicyEdit, res),
			CanDelete: az.Can(user, authz.ActionTLSPolicyDelete, res),
		})
	}

	data := map[string]any{
		"Title":       trMsg(r, h.cfg, "tlspolicies.title"),
		"ActiveNav":   "tlspolicies",
		"Policies":    views,
		"SearchQuery": searchQuery,
	}

	h.render.Render(w, r, "tlspolicies.html", data)
}

func (h *TLSPolicyHandler) CreatePolicy(w http.ResponseWriter, r *http.Request) {
	user, ok := session.GetUserFromContext(r.Context())
	if !ok {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}
	if !h.authorizer().Can(user, authz.ActionTLSPolicyCreate, authz.Resource{Type: "tlspolicy"}) {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}

	if r.Method == http.MethodPost {
		h.handleCreatePolicyPost(w, r)
		return
	}
	h.handleCreatePolicyGet(w, r, model.TLSPolicy{Policy: "may"}, nil)
}

func (h *TLSPolicyHandler) handleCreatePolicyGet(w http.ResponseWriter, r *http.Request, policy model.TLSPolicy, formErr error) {
	data := map[string]any{
		"Title":     trMsg(r, h.cfg, "tlspolicies.create_btn"),
		"ActiveNav": "tlspolicies",
		"Policy":    policy,
		"IsEdit":    false,
		"Error":     formErr,
	}
	h.render.Render(w, r, "tlspolicy_form.html", data)
}

func (h *TLSPolicyHandler) handleCreatePolicyPost(w http.ResponseWriter, r *http.Request) {
	user, ok := session.GetUserFromContext(r.Context())
	if !ok {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Error parsing form", http.StatusBadRequest)
		return
	}

	domain := strings.TrimSpace(r.FormValue("domain"))
	policy := strings.TrimSpace(r.FormValue("policy"))
	params := strings.TrimSpace(r.FormValue("params"))

	if !h.authorizer().Can(user, authz.ActionTLSPolicyCreate, authz.Resource{Type: "tlspolicy", Domain: domain}) {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}

	submitted := model.TLSPolicy{
		Domain: domain,
		Policy: policy,
		Params: params,
	}

	if domain == "" || policy == "" {
		h.handleCreatePolicyGet(w, r, submitted, trErr(r, h.cfg, "tlspolicies.err_create_required"))
		return
	}
	if !validTLSPolicies[policy] {
		h.handleCreatePolicyGet(w, r, submitted, trErr(r, h.cfg, "tlspolicies.err_invalid_policy", policy))
		return
	}

	if err := h.store.CreateTLSPolicy(r.Context(), domain, policy, params); err != nil {
		log.Printf("Error creating tlspolicy for domain '%s': %v", domain, err)
		if isDuplicateEntryError(err) {
			h.handleCreatePolicyGet(w, r, submitted, trErr(r, h.cfg, "tlspolicies.err_dup", domain))
			return
		}
		h.handleCreatePolicyGet(w, r, submitted, trErr(r, h.cfg, "tlspolicies.err_create_failed"))
		return
	}

	if newPolicy, err := h.store.GetTLSPolicyByDomain(r.Context(), domain); err == nil {
		h.logger.Log(r.Context(), "create_tlspolicy", "tlspolicy", 0, nil, newPolicy)
	}

	view.SetFlash(w, "success", trMsg(r, h.cfg, "tlspolicies.flash_created", domain))
	http.Redirect(w, r, "/tlspolicies", http.StatusSeeOther)
}

func (h *TLSPolicyHandler) EditPolicy(w http.ResponseWriter, r *http.Request) {
	domain := r.PathValue("domain")
	if domain == "" {
		http.NotFound(w, r)
		return
	}

	user, ok := session.GetUserFromContext(r.Context())
	if !ok {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}
	if !h.authorizer().Can(user, authz.ActionTLSPolicyEdit, authz.Resource{Type: "tlspolicy", Domain: domain}) {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}

	if r.Method == http.MethodPost {
		h.handleUpdatePolicyPost(w, r, domain)
		return
	}
	h.handleEditPolicyGet(w, r, domain, nil)
}

func (h *TLSPolicyHandler) renderEditPolicyForm(w http.ResponseWriter, r *http.Request, policy model.TLSPolicy, formErr error) {
	data := map[string]any{
		"Title":     trMsg(r, h.cfg, "common.edit"),
		"ActiveNav": "tlspolicies",
		"Policy":    policy,
		"IsEdit":    true,
		"Error":     formErr,
	}
	h.render.Render(w, r, "tlspolicy_form.html", data)
}

func (h *TLSPolicyHandler) handleEditPolicyGet(w http.ResponseWriter, r *http.Request, domain string, formErr error) {
	policy, err := h.store.GetTLSPolicyByDomain(r.Context(), domain)
	if err != nil {
		log.Printf("Error fetching tlspolicy for edit: %v", err)
		http.NotFound(w, r)
		return
	}

	h.renderEditPolicyForm(w, r, policy, formErr)
}

func (h *TLSPolicyHandler) handleUpdatePolicyPost(w http.ResponseWriter, r *http.Request, domain string) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Error parsing form", http.StatusBadRequest)
		return
	}

	policy := strings.TrimSpace(r.FormValue("policy"))
	params := strings.TrimSpace(r.FormValue("params"))

	submitted := model.TLSPolicy{
		Domain: domain,
		Policy: policy,
		Params: params,
	}

	if policy == "" {
		h.renderEditPolicyForm(w, r, submitted, trErr(r, h.cfg, "tlspolicies.err_policy_required"))
		return
	}
	if !validTLSPolicies[policy] {
		h.renderEditPolicyForm(w, r, submitted, trErr(r, h.cfg, "tlspolicies.err_invalid_policy", policy))
		return
	}

	oldPolicy, err := h.store.GetTLSPolicyByDomain(r.Context(), domain)
	if err != nil {
		http.NotFound(w, r)
		return
	}

	if err := h.store.UpdateTLSPolicy(r.Context(), domain, policy, params); err != nil {
		log.Printf("Error updating tlspolicy for domain %s: %v", domain, err)
		h.renderEditPolicyForm(w, r, submitted, trErr(r, h.cfg, "tlspolicies.err_update_failed"))
		return
	}

	if newPolicy, err := h.store.GetTLSPolicyByDomain(r.Context(), domain); err == nil {
		h.logger.Log(r.Context(), "update_tlspolicy", "tlspolicy", 0, oldPolicy, newPolicy)
	}

	view.SetFlash(w, "success", trMsg(r, h.cfg, "tlspolicies.flash_updated", domain))
	http.Redirect(w, r, "/tlspolicies", http.StatusSeeOther)
}

func (h *TLSPolicyHandler) DeletePolicy(w http.ResponseWriter, r *http.Request) {
	user, ok := session.GetUserFromContext(r.Context())
	if !ok {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}
	domain := r.PathValue("domain")
	if !h.authorizer().Can(user, authz.ActionTLSPolicyDelete, authz.Resource{Type: "tlspolicy", Domain: domain}) {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}

	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}

	if domain == "" {
		http.NotFound(w, r)
		return
	}

	oldPolicy, err := h.store.GetTLSPolicyByDomain(r.Context(), domain)
	if err != nil {
		http.NotFound(w, r)
		return
	}

	if err := h.store.DeleteTLSPolicy(r.Context(), domain); err != nil {
		log.Printf("Error deleting tlspolicy for domain %s: %v", domain, err)
		view.SetFlash(w, "error", trMsg(r, h.cfg, "tlspolicies.err_delete_failed"))
		http.Redirect(w, r, "/tlspolicies", http.StatusSeeOther)
		return
	}

	h.logger.Log(r.Context(), "delete_tlspolicy", "tlspolicy", 0, oldPolicy, nil)

	view.SetFlash(w, "success", trMsg(r, h.cfg, "tlspolicies.flash_deleted", domain))
	http.Redirect(w, r, "/tlspolicies", http.StatusSeeOther)
}
