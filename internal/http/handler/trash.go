package handler

import (
	"database/sql"
	"errors"
	"log"
	"net/http"
	"strconv"

	"github.com/dominikschulz/vboxadm-go/internal/auditlog"
	"github.com/dominikschulz/vboxadm-go/internal/authz"
	"github.com/dominikschulz/vboxadm-go/internal/config"
	"github.com/dominikschulz/vboxadm-go/internal/session"
	"github.com/dominikschulz/vboxadm-go/internal/store"
	"github.com/dominikschulz/vboxadm-go/internal/view"
)

// TrashHandler manages inspection, restoration, and permanent database purge of
// soft-deleted domains and mailboxes.
type TrashHandler struct {
	cfg    *config.Config
	store  store.Store
	render *view.TemplateRenderer
	logger *auditlog.Logger
	authz  *authz.Engine
}

// NewTrashHandler creates a new TrashHandler instance.
func NewTrashHandler(st store.Store, render *view.TemplateRenderer, logger *auditlog.Logger) *TrashHandler {
	return &TrashHandler{
		store:  st,
		render: render,
		logger: logger,
		authz:  authz.NewDefault(nil),
	}
}

func (h *TrashHandler) WithConfig(cfg *config.Config) *TrashHandler {
	h.cfg = cfg
	return h
}

func (h *TrashHandler) WithAuthorizer(az *authz.Engine) *TrashHandler {
	if az != nil {
		h.authz = az
	}
	return h
}

func (h *TrashHandler) authorizer() *authz.Engine {
	if h.authz == nil {
		h.authz = authz.NewDefault(h.cfg)
	}
	return h.authz
}

func (h *TrashHandler) requireAction(w http.ResponseWriter, r *http.Request, action string) (session.SessionData, bool) {
	user, ok := session.GetUserFromContext(r.Context())
	if !ok {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return session.SessionData{}, false
	}
	if !h.authorizer().Can(user, action, authz.Resource{Type: "trash"}) {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return session.SessionData{}, false
	}
	return user, true
}

// Trash lists all soft-deleted domains and mailboxes awaiting retention cleanup.
func (h *TrashHandler) Trash(w http.ResponseWriter, r *http.Request) {
	user, ok := h.requireAction(w, r, authz.ActionTrashView)
	if !ok {
		return
	}

	deletedDomains, err := h.store.ListSoftDeletedDomains(r.Context())
	if err != nil {
		log.Printf("Error fetching soft-deleted domains: %v", err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}

	deletedMailboxes, err := h.store.ListSoftDeletedMailboxes(r.Context())
	if err != nil {
		log.Printf("Error fetching soft-deleted mailboxes: %v", err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}

	az := h.authorizer()
	res := authz.Resource{Type: "trash"}

	data := map[string]any{
		"Title":             trMsg(r, h.cfg, "trash.title"),
		"ActiveNav":         "trash",
		"DeletedDomains":    deletedDomains,
		"DeletedMailboxes":  deletedMailboxes,
		"CanRestoreDomain":  az.Can(user, authz.ActionTrashRestoreDomain, res),
		"CanPurgeDomain":    az.Can(user, authz.ActionTrashPurgeDomain, res),
		"CanRestoreMailbox": az.Can(user, authz.ActionTrashRestoreMailbox, res),
		"CanPurgeMailbox":   az.Can(user, authz.ActionTrashPurgeMailbox, res),
	}
	h.render.Render(w, r, "trash.html", data)
}

// RestoreDomain clears deleted_at on a soft-deleted domain.
func (h *TrashHandler) RestoreDomain(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.requireAction(w, r, authz.ActionTrashRestoreDomain); !ok {
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}

	id, ok := parseIDParam(w, r, "Invalid domain ID")
	if !ok {
		return
	}

	oldDomain, err := h.store.GetSoftDeletedDomainByID(r.Context(), id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			http.NotFound(w, r)
			return
		}
		log.Printf("Error fetching soft-deleted domain %d for restore: %v", id, err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}

	if err := h.store.RestoreDomain(r.Context(), id); err != nil {
		log.Printf("Error restoring domain %d: %v", id, err)
		view.SetFlash(w, "error", trMsg(r, h.cfg, "trash.err_restore_domain"))
		http.Redirect(w, r, "/trash", http.StatusSeeOther)
		return
	}

	if newDomain, err := h.store.GetDomainByID(r.Context(), id); err == nil {
		h.logger.Log(r.Context(), "restore_domain", "domain", id, oldDomain, newDomain)
	}

	view.SetFlash(w, "success", trMsg(r, h.cfg, "trash.flash_domain_restored", oldDomain.Name))
	http.Redirect(w, r, "/trash", http.StatusSeeOther)
}

// PurgeDomain permanently deletes a soft-deleted domain row from the database.
func (h *TrashHandler) PurgeDomain(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.requireAction(w, r, authz.ActionTrashPurgeDomain); !ok {
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}

	id, ok := parseIDParam(w, r, "Invalid domain ID")
	if !ok {
		return
	}

	oldDomain, err := h.store.GetSoftDeletedDomainByID(r.Context(), id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			http.NotFound(w, r)
			return
		}
		log.Printf("Error fetching soft-deleted domain %d for purge: %v", id, err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}

	if err := h.store.PurgeDomain(r.Context(), id); err != nil {
		log.Printf("Error purging domain %d: %v", id, err)
		view.SetFlash(w, "error", trMsg(r, h.cfg, "trash.err_purge_domain"))
		http.Redirect(w, r, "/trash", http.StatusSeeOther)
		return
	}

	h.logger.Log(r.Context(), "purge_domain", "domain", id, oldDomain, nil)

	view.SetFlash(w, "success", trMsg(r, h.cfg, "trash.flash_domain_purged", oldDomain.Name))
	http.Redirect(w, r, "/trash", http.StatusSeeOther)
}

// RestoreMailbox clears deleted_at on a soft-deleted mailbox unless its parent domain is also soft-deleted.
func (h *TrashHandler) RestoreMailbox(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.requireAction(w, r, authz.ActionTrashRestoreMailbox); !ok {
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}

	id, ok := parseIDParam(w, r, "Invalid mailbox ID")
	if !ok {
		return
	}

	oldMailbox, domainDeleted, err := h.store.GetSoftDeletedMailboxByID(r.Context(), id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			http.NotFound(w, r)
			return
		}
		log.Printf("Error fetching soft-deleted mailbox %d for restore: %v", id, err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}

	if domainDeleted {
		view.SetFlash(w, "error", trMsg(r, h.cfg, "trash.err_parent_deleted"))
		http.Redirect(w, r, "/trash", http.StatusSeeOther)
		return
	}

	if err := h.store.RestoreMailbox(r.Context(), id); err != nil {
		log.Printf("Error restoring mailbox %d: %v", id, err)
		view.SetFlash(w, "error", trMsg(r, h.cfg, "trash.err_restore_mailbox"))
		http.Redirect(w, r, "/trash", http.StatusSeeOther)
		return
	}

	if newMailbox, err := h.store.GetMailboxByID(r.Context(), id); err == nil {
		h.logger.Log(r.Context(), "restore_mailbox", "mailbox", id, oldMailbox, newMailbox)
	}

	view.SetFlash(w, "success", trMsg(r, h.cfg, "trash.flash_mailbox_restored", oldMailbox.LocalPart))
	http.Redirect(w, r, "/trash", http.StatusSeeOther)
}

// PurgeMailbox permanently deletes a soft-deleted mailbox row from the database.
func (h *TrashHandler) PurgeMailbox(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.requireAction(w, r, authz.ActionTrashPurgeMailbox); !ok {
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}

	id, ok := parseIDParam(w, r, "Invalid mailbox ID")
	if !ok {
		return
	}

	oldMailbox, _, err := h.store.GetSoftDeletedMailboxByID(r.Context(), id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			http.NotFound(w, r)
			return
		}
		log.Printf("Error fetching soft-deleted mailbox %d for purge: %v", id, err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}

	if err := h.store.PurgeMailbox(r.Context(), id); err != nil {
		log.Printf("Error purging mailbox %d: %v", id, err)
		view.SetFlash(w, "error", trMsg(r, h.cfg, "trash.err_purge_mailbox"))
		http.Redirect(w, r, "/trash", http.StatusSeeOther)
		return
	}

	h.logger.Log(r.Context(), "purge_mailbox", "mailbox", id, oldMailbox, nil)

	view.SetFlash(w, "success", trMsg(r, h.cfg, "trash.flash_mailbox_purged", oldMailbox.LocalPart))
	http.Redirect(w, r, "/trash", http.StatusSeeOther)
}

func parseIDParam(w http.ResponseWriter, r *http.Request, errMsg string) (int, bool) {
	idStr := r.PathValue("id")
	if idStr == "" {
		http.NotFound(w, r)
		return 0, false
	}
	id, err := strconv.Atoi(idStr)
	if err != nil {
		http.Error(w, errMsg, http.StatusBadRequest)
		return 0, false
	}
	return id, true
}
