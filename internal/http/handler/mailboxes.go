package handler

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/dominikschulz/vboxadm-go/internal/auditlog"
	"github.com/dominikschulz/vboxadm-go/internal/authz"
	"github.com/dominikschulz/vboxadm-go/internal/config"
	"github.com/dominikschulz/vboxadm-go/internal/crypto/argon2id"
	"github.com/dominikschulz/vboxadm-go/internal/model"
	"github.com/dominikschulz/vboxadm-go/internal/passwordpolicy"
	"github.com/dominikschulz/vboxadm-go/internal/session"
	"github.com/dominikschulz/vboxadm-go/internal/store"
	"github.com/dominikschulz/vboxadm-go/internal/view"
)

// MailboxesHandler holds the dependencies for the mailboxes handlers.
type MailboxesHandler struct {
	cfg    *config.Config
	store  store.Store
	render *view.TemplateRenderer
	logger *auditlog.Logger
	authz  *authz.Engine
}

// NewMailboxesHandler creates a new handler with its dependencies.
func NewMailboxesHandler(cfg *config.Config, st store.Store, render *view.TemplateRenderer, logger *auditlog.Logger) *MailboxesHandler {
	return &MailboxesHandler{
		cfg:    cfg,
		store:  st,
		render: render,
		logger: logger,
		authz:  authz.NewDefault(cfg),
	}
}

// WithAuthorizer attaches a shared CEL policy engine to the handler.
func (h *MailboxesHandler) WithAuthorizer(az *authz.Engine) *MailboxesHandler {
	if az != nil {
		h.authz = az
	}
	return h
}

func (h *MailboxesHandler) authorizer() *authz.Engine {
	if h.authz == nil {
		h.authz = authz.NewDefault(h.cfg)
	}
	return h.authz
}

func (h *MailboxesHandler) hasCustomRulesOrExtraDomains(user session.SessionData) bool {
	az := h.authorizer()
	return az.HasExtraManagedDomains(user) || len(az.CustomRoles(user)) > 0 || (h.cfg != nil && len(h.cfg.Authz.Rules) > 0)
}

func (h *MailboxesHandler) mailboxResource(ctx context.Context, mb model.Mailbox) authz.Resource {
	domainName := ""
	if mb.DomainID > 0 && h.hasCustomDomainNeed(mb.DomainID) {
		if d, err := h.store.GetDomainByID(ctx, mb.DomainID); err == nil {
			domainName = d.Name
		}
	}
	ownerEmail := mb.LocalPart
	if domainName != "" && mb.LocalPart != "" {
		ownerEmail = mb.LocalPart + "@" + domainName
	}
	return authz.Resource{
		Type:                "mailbox",
		ID:                  mb.ID,
		DomainID:            mb.DomainID,
		Domain:              domainName,
		OwnerID:             mb.ID,
		OwnerEmail:          ownerEmail,
		TargetIsSiteAdmin:   mb.IsSiteAdmin,
		TargetIsDomainAdmin: mb.IsDomainAdmin,
	}
}

func (h *MailboxesHandler) hasCustomDomainNeed(domainID int) bool {
	if h.cfg == nil || domainID <= 0 {
		return false
	}
	return len(h.cfg.Authz.MultiDomainAdmins) > 0 || len(h.cfg.Authz.Rules) > 0
}

// MailboxView is a struct tailored for the mailboxes.html template.
type MailboxView struct {
	ID                int
	DomainID          int
	LocalPart         string
	DomainName        string
	Name              string
	Quota             int64
	QuotaUsed         sql.NullInt64
	QuotaMessages     sql.NullInt64
	QuotaUpdatedAt    sql.NullTime
	IsActive          bool
	IsSiteAdmin       bool
	IsDomainAdmin     bool
	VacationIsOn      bool
	VacationStartDate sql.NullTime
	VacationEndDate   sql.NullTime
	VacationStatus    string
	Has2FA            bool
	AppPasswordCount  int
	CanEdit           bool
	CanDelete         bool
	CanReset2FA       bool
	CanRevokeAppPws   bool
}

func computeVacationStatus(isOn bool, startDate, endDate sql.NullTime, now time.Time) string {
	if !isOn {
		return ""
	}
	today := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	if endDate.Valid {
		endDay := time.Date(endDate.Time.Year(), endDate.Time.Month(), endDate.Time.Day(), 0, 0, 0, 0, time.UTC)
		if endDay.Before(today) {
			return "Ended"
		}
	}
	if startDate.Valid {
		startDay := time.Date(startDate.Time.Year(), startDate.Time.Month(), startDate.Time.Day(), 0, 0, 0, 0, time.UTC)
		if startDay.After(today) {
			return "Scheduled"
		}
	}
	return "On"
}

func parseNullDate(s string) (sql.NullTime, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return sql.NullTime{Valid: false}, nil
	}
	t, err := time.Parse("2006-01-02", s)
	if err != nil {
		return sql.NullTime{Valid: false}, err
	}
	return sql.NullTime{Time: t, Valid: true}, nil
}

func (h *MailboxesHandler) duplicateMailboxError(ctx context.Context, r *http.Request, domainID int, localPart string) error {
	softDeletedCount, err := h.store.CountSoftDeletedMailbox(ctx, domainID, localPart)
	if err == nil && softDeletedCount > 0 {
		return trErr(r, h.cfg, "mailboxes.err_dup_soft_deleted", localPart)
	}
	return trErr(r, h.cfg, "mailboxes.err_dup", localPart)
}

func (h *MailboxesHandler) validateMailboxCommonFields(r *http.Request, mailbox model.Mailbox, quota int64, startErr, endErr error) error {
	if startErr != nil || endErr != nil {
		return trErr(r, h.cfg, "mailboxes.err_vacation_date_format")
	}
	if mailbox.VacationStartDate.Valid && mailbox.VacationEndDate.Valid && mailbox.VacationEndDate.Time.Before(mailbox.VacationStartDate.Time) {
		return trErr(r, h.cfg, "mailboxes.err_vacation_date_order")
	}
	if quota < 0 {
		return errors.New("quota must be a non-negative integer (MiB)")
	}
	return nil
}

func (h *MailboxesHandler) validateAndHashMailboxPassword(r *http.Request, user session.SessionData, domainID int, localPart, password, knownDomain string) (string, error) {
	policyDomain := knownDomain
	if policyDomain == "" && domainID == user.DomainID {
		if parts := strings.SplitN(user.Email, "@", 2); len(parts) == 2 {
			policyDomain = parts[1]
		}
	}
	if v := passwordpolicy.Validate(h.cfg.Auth.PasswordPolicy, password, localPart, policyDomain); v != nil {
		return "", trErr(r, h.cfg, v.Key, v.Args...)
	}
	hashedPassword, err := argon2id.Generate(password, 0)
	if err != nil {
		log.Printf("Error generating password hash: %v", err)
		return "", trErr(r, h.cfg, "mailboxes.err_password_process")
	}
	if ok, err := argon2id.Validate(password, hashedPassword); !ok || err != nil {
		log.Printf("Password validation failed after hashing: %v", err)
		return "", trErr(r, h.cfg, "mailboxes.err_password_process")
	}
	return hashedPassword, nil
}

type mailboxFormInput struct {
	domainID          int
	localPart         string
	password          string
	name              string
	quota             int64
	isActive          bool
	isDomainAdmin     bool
	isSiteAdmin       bool
	vacationIsOn      bool
	vacationSubject   string
	vacationBody      string
	vacationStartDate sql.NullTime
	vacationEndDate   sql.NullTime
	startErr          error
	endErr            error
}

func parseMailboxFormInput(r *http.Request) mailboxFormInput {
	domainID, _ := strconv.Atoi(r.FormValue("domain_id"))
	quota, quotaErr := strconv.ParseInt(strings.TrimSpace(r.FormValue("quota")), 10, 64)
	if r.FormValue("quota") != "" && (quotaErr != nil || quota < 0 || quota > 10*1024*1024) {
		quota = -1
	}
	startDate, startErr := parseNullDate(r.FormValue("vacation_start_date"))
	endDate, endErr := parseNullDate(r.FormValue("vacation_end_date"))
	return mailboxFormInput{
		domainID:          domainID,
		localPart:         strings.TrimSpace(r.FormValue("local_part")),
		password:          r.FormValue("password"),
		name:              strings.TrimSpace(r.FormValue("name")),
		quota:             quota,
		isActive:          r.FormValue("is_active") == "on",
		isDomainAdmin:     r.FormValue("is_domain_admin") == "on",
		isSiteAdmin:       r.FormValue("is_site_admin") == "on",
		vacationIsOn:      r.FormValue("vacation_is_on") == "on",
		vacationSubject:   r.FormValue("vacation_subject"),
		vacationBody:      r.FormValue("vacation_body"),
		vacationStartDate: startDate,
		vacationEndDate:   endDate,
		startErr:          startErr,
		endErr:            endErr,
	}
}

func (in mailboxFormInput) toModel(id int) model.Mailbox {
	return model.Mailbox{
		ID:                id,
		DomainID:          in.domainID,
		LocalPart:         in.localPart,
		Name:              in.name,
		Quota:             in.quota * 1024 * 1024,
		IsActive:          in.isActive,
		IsDomainAdmin:     in.isDomainAdmin,
		IsSiteAdmin:       in.isSiteAdmin,
		VacationIsOn:      in.vacationIsOn,
		VacationSubject:   in.vacationSubject,
		VacationBody:      in.vacationBody,
		VacationStartDate: in.vacationStartDate,
		VacationEndDate:   in.vacationEndDate,
	}
}

func applyMailboxUpdateMask(in mailboxFormInput, oldMailbox model.Mailbox, canEdit, canEditAdminFields, canEditRoles bool) mailboxFormInput {
	if !canEditAdminFields {
		in.domainID = oldMailbox.DomainID
		in.localPart = oldMailbox.LocalPart
		in.quota = oldMailbox.Quota / (1024 * 1024)
		in.isActive = oldMailbox.IsActive
	}
	if !canEditRoles {
		in.isSiteAdmin = oldMailbox.IsSiteAdmin
		in.isDomainAdmin = oldMailbox.IsDomainAdmin
	}
	if !canEdit {
		// Password-reset-only role (e.g., helpdesk): preserve all profile and vacation fields.
		in.name = oldMailbox.Name
		in.vacationIsOn = oldMailbox.VacationIsOn
		in.vacationSubject = oldMailbox.VacationSubject
		in.vacationBody = oldMailbox.VacationBody
		in.vacationStartDate = oldMailbox.VacationStartDate
		in.vacationEndDate = oldMailbox.VacationEndDate
		in.startErr = nil
		in.endErr = nil
	}
	return in
}

func revokeSessionsOnMailboxMutation(user session.SessionData, targetID int, oldMailbox model.Mailbox, isActive, isSiteAdmin, isDomainAdmin, passwordChanged bool) {
	deactivated := oldMailbox.IsActive && !isActive
	roleChanged := oldMailbox.IsSiteAdmin != isSiteAdmin || oldMailbox.IsDomainAdmin != isDomainAdmin
	if deactivated || roleChanged {
		_ = session.DeleteByUserID(targetID)
		return
	}
	if passwordChanged {
		if user.UserID == targetID && user.IDHash != "" {
			_ = session.DeleteByUserIDExcept(targetID, user.IDHash)
			return
		}
		_ = session.DeleteByUserID(targetID)
	}
}

func (h *MailboxesHandler) syncRenamedMailboxQuotaUsage(ctx context.Context, oldMailbox model.Mailbox, domainID int, localPart string) {
	if oldMailbox.LocalPart == localPart && oldMailbox.DomainID == domainID {
		return
	}
	oldDomain, oldErr := h.store.GetDomainByID(ctx, oldMailbox.DomainID)
	newDomain := oldDomain
	newErr := oldErr
	if domainID != oldMailbox.DomainID {
		newDomain, newErr = h.store.GetDomainByID(ctx, domainID)
	}
	if oldErr == nil && newErr == nil {
		_ = h.store.RenameMailboxQuotaUsage(
			ctx,
			oldMailbox.LocalPart+"@"+oldDomain.Name,
			localPart+"@"+newDomain.Name,
		)
	}
}

// Mailboxes handles the request for the mailboxes list page.
func (h *MailboxesHandler) Mailboxes(w http.ResponseWriter, r *http.Request) {
	user, ok := session.GetUserFromContext(r.Context())
	if !ok {
		log.Printf("Unauthorized access attempt to mailboxes")
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}

	az := h.authorizer()
	canListAll := az.Can(user, authz.ActionMailboxListAll, authz.Resource{Type: "mailbox"})
	canList := canListAll || az.Can(user, authz.ActionMailboxList, authz.Resource{Type: "mailbox"})
	if !canList {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}

	domainFilter := ""
	searchQuery := strings.TrimSpace(r.URL.Query().Get("q"))
	filter := store.MailboxListFilter{Search: searchQuery}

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
		userID := user.UserID
		filter.MailboxID = &userID
	}

	totalCount, err := h.store.CountMailboxes(r.Context(), filter)
	if err != nil {
		log.Printf("Error counting mailboxes: %v", err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}

	page, perPage := parsePagination(r, 25)
	pagination := newPagination(page, perPage, totalCount, "/mailboxes", r.URL.Query())
	filter.Limit = pagination.PerPage
	filter.Offset = pagination.Offset

	items, err := h.store.ListMailboxes(r.Context(), filter)
	if err != nil {
		log.Printf("Error fetching mailboxes: %v", err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}

	var webauthnUsers map[int]bool
	var appPwCounts map[int]int
	if len(items) > 0 {
		ids := make([]int, 0, len(items))
		for _, item := range items {
			ids = append(ids, item.ID)
		}
		if h.cfg != nil && h.cfg.WebAuthn.Enabled {
			webauthnUsers, _ = h.store.ListMailboxesWithWebAuthn(r.Context(), ids)
		}
		appPwCounts, _ = h.store.CountActiveAppPasswordsByMailboxes(r.Context(), ids)
	}

	now := time.Now()
	twoFAFeatureEnabled := (h.cfg != nil && h.cfg.Auth.EnableTOTP) || (h.cfg != nil && h.cfg.WebAuthn.Enabled)
	var mailboxes []MailboxView
	for _, item := range items {
		has2FA := item.Has2FA || (webauthnUsers != nil && webauthnUsers[item.ID])
		apCount := appPwCounts[item.ID]
		res := authz.Resource{
			Type:                "mailbox",
			ID:                  item.ID,
			DomainID:            item.DomainID,
			Domain:              item.DomainName,
			OwnerID:             item.ID,
			OwnerEmail:          item.LocalPart + "@" + item.DomainName,
			TargetIsSiteAdmin:   item.IsSiteAdmin,
			TargetIsDomainAdmin: item.IsDomainAdmin,
		}
		mb := MailboxView{
			ID:                item.ID,
			DomainID:          item.DomainID,
			LocalPart:         item.LocalPart,
			DomainName:        item.DomainName,
			Name:              item.Name,
			Quota:             item.Quota,
			QuotaUsed:         item.QuotaUsed,
			QuotaMessages:     item.QuotaMessages,
			QuotaUpdatedAt:    item.QuotaUpdatedAt,
			IsActive:          item.IsActive,
			IsSiteAdmin:       item.IsSiteAdmin,
			IsDomainAdmin:     item.IsDomainAdmin,
			VacationIsOn:      item.VacationIsOn,
			VacationStartDate: item.VacationStartDate,
			VacationEndDate:   item.VacationEndDate,
			Has2FA:            has2FA,
			AppPasswordCount:  apCount,
		}
		mb.VacationStatus = computeVacationStatus(mb.VacationIsOn, mb.VacationStartDate, mb.VacationEndDate, now)
		mb.CanEdit = az.Can(user, authz.ActionMailboxEdit, res) || az.Can(user, authz.ActionMailboxResetPassword, res)
		mb.CanDelete = az.Can(user, authz.ActionMailboxDelete, res)
		mb.CanReset2FA = twoFAFeatureEnabled && mb.Has2FA && az.Can(user, authz.ActionMailboxReset2FA, res)
		mb.CanRevokeAppPws = apCount > 0 && az.Can(user, authz.ActionMailboxReset2FA, res)
		mailboxes = append(mailboxes, mb)
	}

	var filterDomains []model.Domain
	if canListAll {
		filterDomains, _ = fetchManagedDomainsForUser(r.Context(), h.store, az, true)
	} else if az.HasExtraManagedDomains(user) {
		filterDomains, _ = fetchManagedDomainsForUser(r.Context(), h.store, az, false)
	}

	showFilterBar := canListAll || user.IsDomainAdmin || az.HasExtraManagedDomains(user)

	data := map[string]any{
		"Title":          trMsg(r, h.cfg, "mailboxes.title"),
		"ActiveNav":      "mailboxes",
		"Mailboxes":      mailboxes,
		"FilterDomains":  filterDomains,
		"ShowFilterBar":  showFilterBar,
		"SearchQuery":    searchQuery,
		"DomainFilter":   domainFilter,
		"ClearDomainURL": buildClearFilterURL("/mailboxes", r.URL.Query(), "domain"),
		"Pagination":     pagination,
		"EnableTOTP":     twoFAFeatureEnabled,
	}

	h.render.Render(w, r, "mailboxes.html", data)
}

func (h *MailboxesHandler) handleMailboxFormGet(w http.ResponseWriter, r *http.Request, mailbox model.Mailbox, formErr error) {
	user, ok := session.GetUserFromContext(r.Context())
	if !ok {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}

	az := h.authorizer()
	isCreate := mailbox.ID == 0
	canCreateAny := az.Can(user, authz.ActionMailboxCreate, authz.Resource{Type: "mailbox"})

	var domains []model.Domain
	var err error
	if isCreate || user.IsSiteAdmin || user.IsDomainAdmin || az.HasExtraManagedDomains(user) || canCreateAny {
		allowAll := az.Can(user, authz.ActionMailboxListAll, authz.Resource{Type: "mailbox"}) && user.IsSiteAdmin
		if user.IsSiteAdmin {
			allowAll = true
		}
		domains, err = fetchManagedDomainsForUser(r.Context(), h.store, az, allowAll)
		if err != nil {
			// Fallback for e.g. helpdesk editing a single mailbox in a domain they don't manage as DomainAdmin
			targetDomainID := mailbox.DomainID
			if targetDomainID == 0 {
				targetDomainID = user.DomainID
			}
			d, domErr := h.store.GetDomainByID(r.Context(), targetDomainID)
			if domErr != nil {
				log.Printf("Error fetching domains: %v", err)
				http.Error(w, "Internal Server Error", http.StatusInternalServerError)
				return
			}
			domains = []model.Domain{d}
		}
	} else {
		targetDomainID := mailbox.DomainID
		if targetDomainID == 0 {
			targetDomainID = user.DomainID
		}
		d, err := h.store.GetDomainByID(r.Context(), targetDomainID)
		if err != nil {
			log.Printf("Error fetching regular user domain %d: %v", targetDomainID, err)
			http.Error(w, "Internal Server Error", http.StatusInternalServerError)
			return
		}
		domains = []model.Domain{d}
	}

	domainName := domainNameFromList(domains, mailbox.DomainID)
	if !isCreate && domainName != "" && !mailbox.QuotaUsed.Valid {
		if usage, found, err := h.store.GetMailboxQuotaUsage(r.Context(), mailbox.LocalPart+"@"+domainName); err == nil && found {
			mailbox.QuotaUsed = sql.NullInt64{Int64: usage.Bytes, Valid: true}
			mailbox.QuotaMessages = sql.NullInt64{Int64: usage.Messages, Valid: true}
			mailbox.QuotaUpdatedAt = sql.NullTime{Time: usage.UpdatedAt, Valid: true}
		}
	}
	res := authz.Resource{
		Type:                "mailbox",
		ID:                  mailbox.ID,
		DomainID:            mailbox.DomainID,
		Domain:              domainName,
		OwnerID:             mailbox.ID,
		TargetIsSiteAdmin:   mailbox.IsSiteAdmin,
		TargetIsDomainAdmin: mailbox.IsDomainAdmin,
	}

	canEditProfile := isCreate || az.Can(user, authz.ActionMailboxEdit, res)
	canEditAdminFields := isCreate || az.Can(user, authz.ActionMailboxEditAdminFields, res)
	canEditRoles := az.Can(user, authz.ActionMailboxEditRoles, res)
	canResetPassword := isCreate || az.Can(user, authz.ActionMailboxResetPassword, res) || canEditProfile

	data := map[string]any{
		"Title":                   trMsg(r, h.cfg, "mailboxes.manage_title"),
		"ActiveNav":               "mailboxes",
		"Mailbox":                 mailbox,
		"DomainName":              domainName,
		"Domains":                 domains,
		"Error":                   formErr,
		"IsSiteAdmin":             user.IsSiteAdmin,
		"IsDomainAdmin":           user.IsDomainAdmin,
		"CanEditProfile":          canEditProfile,
		"CanEditAdminFields":      canEditAdminFields,
		"CanEditRoles":            canEditRoles,
		"CanResetPassword":        canResetPassword,
		"PasswordResetOnly":       !isCreate && !canEditProfile && canResetPassword,
		"EnableVacationAssistant": h.cfg != nil && h.cfg.AI.Enabled,
	}

	h.render.Render(w, r, "mailbox_form.html", data)
}

// CreateMailbox handles the creation of a new mailbox.
func (h *MailboxesHandler) CreateMailbox(w http.ResponseWriter, r *http.Request) {
	user, ok := session.GetUserFromContext(r.Context())
	if !ok {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}
	az := h.authorizer()
	if !az.Can(user, authz.ActionMailboxCreate, authz.Resource{Type: "mailbox"}) {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}

	if r.Method == http.MethodPost {
		h.handleCreateMailboxPost(w, r)
		return
	}
	defaultDomainID := 0
	if !user.IsSiteAdmin && user.IsDomainAdmin && !az.HasExtraManagedDomains(user) {
		defaultDomainID = user.DomainID
	}
	h.handleMailboxFormGet(w, r, model.Mailbox{
		DomainID: defaultDomainID,
		IsActive: true,
		Quota:    25 * 1024 * 1024,
	}, nil)
}

// EditMailbox handles the editing of an existing mailbox.
func (h *MailboxesHandler) EditMailbox(w http.ResponseWriter, r *http.Request) {
	user, ok := session.GetUserFromContext(r.Context())
	if !ok {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}

	idStr := r.PathValue("id")
	if idStr == "" {
		http.NotFound(w, r)
		return
	}
	id, err := strconv.Atoi(idStr)
	if err != nil {
		http.Error(w, "Invalid mailbox ID", http.StatusBadRequest)
		return
	}

	if r.Method == http.MethodPost {
		h.handleUpdateMailboxPost(w, r, id)
		return
	}

	az := h.authorizer()
	var domainIDFilter *int
	var mailboxIDFilter *int
	hasCustom := h.hasCustomRulesOrExtraDomains(user)

	switch {
	case user.IsSiteAdmin || hasCustom:
		// Unfiltered lookup; CEL evaluates full resource attributes below.
	case user.IsDomainAdmin:
		domainID := user.DomainID
		domainIDFilter = &domainID
	default:
		selfRes := authz.Resource{Type: "mailbox", ID: id, OwnerID: id, DomainID: user.DomainID}
		if !az.Can(user, authz.ActionMailboxEdit, selfRes) && !az.Can(user, authz.ActionMailboxResetPassword, selfRes) {
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
		userID := user.UserID
		mailboxIDFilter = &userID
	}

	mailbox, err := h.store.GetMailboxForEdit(r.Context(), id, domainIDFilter, mailboxIDFilter)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			http.NotFound(w, r)
			return
		}
		log.Printf("Error fetching mailbox for edit: %v", err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}

	res := h.mailboxResource(r.Context(), mailbox)
	if !az.Can(user, authz.ActionMailboxEdit, res) && !az.Can(user, authz.ActionMailboxResetPassword, res) {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}

	h.handleMailboxFormGet(w, r, mailbox, nil)
}

func (h *MailboxesHandler) handleCreateMailboxPost(w http.ResponseWriter, r *http.Request) {
	user, ok := session.GetUserFromContext(r.Context())
	if !ok {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}

	if err := r.ParseForm(); err != nil {
		http.Error(w, "Error parsing form", http.StatusBadRequest)
		return
	}

	in := parseMailboxFormInput(r)

	az := h.authorizer()
	targetRes := authz.Resource{Type: "mailbox", DomainID: in.domainID}
	if in.domainID > 0 && h.hasCustomDomainNeed(in.domainID) {
		if d, err := h.store.GetDomainByID(r.Context(), in.domainID); err == nil {
			targetRes.Domain = d.Name
		}
	}
	if !az.Can(user, authz.ActionMailboxCreate, targetRes) {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}
	if !az.Can(user, authz.ActionMailboxEditRoles, targetRes) {
		in.isSiteAdmin = false
		in.isDomainAdmin = false
	}

	mailbox := model.Mailbox{
		DomainID:          in.domainID,
		LocalPart:         in.localPart,
		Name:              in.name,
		Quota:             in.quota * 1024 * 1024,
		IsActive:          in.isActive,
		IsDomainAdmin:     in.isDomainAdmin,
		IsSiteAdmin:       in.isSiteAdmin,
		VacationIsOn:      in.vacationIsOn,
		VacationSubject:   in.vacationSubject,
		VacationBody:      in.vacationBody,
		VacationStartDate: in.vacationStartDate,
		VacationEndDate:   in.vacationEndDate,
	}

	if err := h.validateMailboxCommonFields(r, mailbox, in.quota, in.startErr, in.endErr); err != nil {
		h.handleMailboxFormGet(w, r, mailbox, err)
		return
	}

	if in.localPart == "" || in.password == "" || in.domainID == 0 {
		h.handleMailboxFormGet(w, r, mailbox, trErr(r, h.cfg, "mailboxes.err_create_required"))
		return
	}
	if err := model.ValidateLocalPart(in.localPart); err != nil {
		h.handleMailboxFormGet(w, r, mailbox, err)
		return
	}

	if r.Form.Has("password_confirm") && in.password != r.FormValue("password_confirm") {
		h.handleMailboxFormGet(w, r, mailbox, trErr(r, h.cfg, "mailboxes.err_password_mismatch"))
		return
	}

	hashedPassword, err := h.validateAndHashMailboxPassword(r, user, in.domainID, in.localPart, in.password, targetRes.Domain)
	if err != nil {
		h.handleMailboxFormGet(w, r, mailbox, err)
		return
	}

	newID, err := h.store.CreateMailbox(r.Context(), store.MailboxCreateParams{
		DomainID:          in.domainID,
		LocalPart:         in.localPart,
		PasswordHash:      hashedPassword,
		Name:              in.name,
		Quota:             in.quota * 1024 * 1024,
		IsActive:          in.isActive,
		IsDomainAdmin:     in.isDomainAdmin,
		IsSiteAdmin:       in.isSiteAdmin,
		VacationIsOn:      in.vacationIsOn,
		VacationSubject:   in.vacationSubject,
		VacationBody:      in.vacationBody,
		VacationStartDate: in.vacationStartDate,
		VacationEndDate:   in.vacationEndDate,
	})
	if err != nil {
		log.Printf("Error creating mailbox: %v", err)
		if isDuplicateEntryError(err) {
			h.handleMailboxFormGet(w, r, mailbox, h.duplicateMailboxError(r.Context(), r, in.domainID, in.localPart))
			return
		}
		h.handleMailboxFormGet(w, r, mailbox, trErr(r, h.cfg, "mailboxes.err_create_failed"))
		return
	}

	if newMailbox, err := h.store.GetMailboxByID(r.Context(), newID); err == nil {
		h.logger.Log(r.Context(), "create_mailbox", "mailbox", newID, nil, newMailbox)
	}

	view.SetFlash(w, "success", trMsg(r, h.cfg, "mailboxes.flash_created", in.localPart))
	http.Redirect(w, r, "/mailboxes", http.StatusSeeOther)
}

func (h *MailboxesHandler) validateUpdateMailboxForm(r *http.Request, mailbox model.Mailbox, in mailboxFormInput, canEdit bool) error {
	if !canEdit && in.password == "" {
		return trErr(r, h.cfg, "mailboxes.err_password_required")
	}
	if err := h.validateMailboxCommonFields(r, mailbox, in.quota, in.startErr, in.endErr); err != nil {
		return err
	}
	if in.localPart == "" || in.domainID == 0 {
		log.Printf("Validation error: local part or domain ID missing")
		return trErr(r, h.cfg, "mailboxes.err_update_required")
	}
	if err := model.ValidateLocalPart(in.localPart); err != nil {
		return err
	}
	if r.Form.Has("password_confirm") && (in.password != "" || r.FormValue("password_confirm") != "") && in.password != r.FormValue("password_confirm") {
		return trErr(r, h.cfg, "mailboxes.err_password_mismatch")
	}
	return nil
}

func (h *MailboxesHandler) handleUpdateMailboxPost(w http.ResponseWriter, r *http.Request, id int) {
	user, ok := session.GetUserFromContext(r.Context())
	if !ok {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}

	if err := r.ParseForm(); err != nil {
		http.Error(w, "Error parsing form", http.StatusBadRequest)
		return
	}

	oldMailbox, err := h.store.GetMailboxByID(r.Context(), id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			http.NotFound(w, r)
			return
		}
		log.Printf("Error fetching mailbox %d for update: %v", id, err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}

	az := h.authorizer()
	oldRes := h.mailboxResource(r.Context(), oldMailbox)
	canEdit := az.Can(user, authz.ActionMailboxEdit, oldRes)
	canEditAdminFields := az.Can(user, authz.ActionMailboxEditAdminFields, oldRes)
	canEditRoles := az.Can(user, authz.ActionMailboxEditRoles, oldRes)
	canResetPassword := az.Can(user, authz.ActionMailboxResetPassword, oldRes) || canEdit

	if !canEdit && !canResetPassword {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}

	in := parseMailboxFormInput(r)

	if canEditAdminFields && in.domainID != oldMailbox.DomainID && !h.canMoveMailboxToDomain(r.Context(), az, user, in.domainID) {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}
	in = applyMailboxUpdateMask(in, oldMailbox, canEdit, canEditAdminFields, canEditRoles)
	mailbox := in.toModel(id)

	if err := h.validateUpdateMailboxForm(r, mailbox, in, canEdit); err != nil {
		h.handleMailboxFormGet(w, r, mailbox, err)
		return
	}

	var pwHashPtr *string
	passwordChanged := false
	if in.password != "" && canResetPassword {
		if user.UserID == id && !user.HasRecentStepUp(session.DefaultStepUpWindow) {
			h.handleMailboxFormGet(w, r, mailbox, trErr(r, h.cfg, "security.err_step_up_required"))
			return
		}
		hashedPassword, err := h.validateAndHashMailboxPassword(r, user, in.domainID, in.localPart, in.password, oldRes.Domain)
		if err != nil {
			h.handleMailboxFormGet(w, r, mailbox, err)
			return
		}
		log.Printf("Updating password for mailbox ID: %d", id)
		pwHashPtr = &hashedPassword
		passwordChanged = true
	}

	err = h.store.UpdateMailbox(r.Context(), store.MailboxUpdateParams{
		ID:                id,
		Name:              in.name,
		VacationIsOn:      in.vacationIsOn,
		VacationSubject:   in.vacationSubject,
		VacationBody:      in.vacationBody,
		VacationStartDate: in.vacationStartDate,
		VacationEndDate:   in.vacationEndDate,
		UpdateAdminFields: canEditAdminFields,
		DomainID:          in.domainID,
		LocalPart:         in.localPart,
		Quota:             in.quota * 1024 * 1024,
		IsActive:          in.isActive,
		UpdateRoleFlags:   canEditRoles,
		IsDomainAdmin:     in.isDomainAdmin,
		IsSiteAdmin:       in.isSiteAdmin,
		PasswordHash:      pwHashPtr,
	})
	if err != nil {
		log.Printf("Error updating mailbox %d: %v", id, err)
		if isDuplicateEntryError(err) {
			h.handleMailboxFormGet(w, r, mailbox, h.duplicateMailboxError(r.Context(), r, in.domainID, in.localPart))
			return
		}
		h.handleMailboxFormGet(w, r, mailbox, trErr(r, h.cfg, "mailboxes.err_update_failed"))
		return
	}

	if canEditAdminFields {
		h.syncRenamedMailboxQuotaUsage(r.Context(), oldMailbox, in.domainID, in.localPart)
	}
	revokeSessionsOnMailboxMutation(user, id, oldMailbox, in.isActive, in.isSiteAdmin, in.isDomainAdmin, passwordChanged)

	if newMailbox, err := h.store.GetMailboxByID(r.Context(), id); err == nil {
		newMailbox.PasswordUpdated = passwordChanged
		h.logger.Log(r.Context(), "update_mailbox", "mailbox", id, oldMailbox, newMailbox)
	}

	view.SetFlash(w, "success", trMsg(r, h.cfg, "mailboxes.flash_updated"))
	if !user.IsSiteAdmin && !user.IsDomainAdmin && !az.Can(user, authz.ActionMailboxListAll, authz.Resource{Type: "mailbox"}) && !az.HasExtraManagedDomains(user) {
		http.Redirect(w, r, fmt.Sprintf("/mailboxes/edit/%d", id), http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/mailboxes", http.StatusSeeOther)
}

func (h *MailboxesHandler) canMoveMailboxToDomain(ctx context.Context, az *authz.Engine, user session.SessionData, domainID int) bool {
	newDomRes := authz.Resource{Type: "mailbox", DomainID: domainID}
	if domainID > 0 && h.hasCustomDomainNeed(domainID) {
		if d, err := h.store.GetDomainByID(ctx, domainID); err == nil {
			newDomRes.Domain = d.Name
		}
	}
	return az.Can(user, authz.ActionMailboxCreate, newDomRes)
}

// DeleteMailbox handles the soft-deletion of a mailbox.
func (h *MailboxesHandler) DeleteMailbox(w http.ResponseWriter, r *http.Request) {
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
		http.Error(w, "Invalid mailbox ID", http.StatusBadRequest)
		return
	}

	oldMailbox, err := h.store.GetMailboxByID(r.Context(), id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			http.NotFound(w, r)
			return
		}
		log.Printf("Error fetching mailbox %d for delete: %v", id, err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}

	res := h.mailboxResource(r.Context(), oldMailbox)
	if !h.authorizer().Can(user, authz.ActionMailboxDelete, res) {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}

	if err := h.store.SoftDeleteMailbox(r.Context(), id); err != nil {
		log.Printf("Error deleting mailbox %d: %v", id, err)
		view.SetFlash(w, "error", trMsg(r, h.cfg, "mailboxes.err_delete_failed"))
		http.Redirect(w, r, "/mailboxes", http.StatusSeeOther)
		return
	}

	_ = session.DeleteByUserID(id)
	h.logger.Log(r.Context(), "delete_mailbox", "mailbox", id, oldMailbox, nil)

	view.SetFlash(w, "success", trMsg(r, h.cfg, "mailboxes.flash_deleted", oldMailbox.LocalPart))
	http.Redirect(w, r, "/mailboxes", http.StatusSeeOther)
}

// Reset2FA allows authorized roles (Site Admin, Domain Admin for non-Site-Admin users, or custom CEL roles)
// to disable/reset two-factor authentication (TOTP and WebAuthn) for a locked-out user.
func (h *MailboxesHandler) Reset2FA(w http.ResponseWriter, r *http.Request) {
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
		http.Error(w, "Invalid mailbox ID", http.StatusBadRequest)
		return
	}

	targetMailbox, err := h.store.GetMailboxByID(r.Context(), id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			http.NotFound(w, r)
			return
		}
		log.Printf("Error fetching mailbox %d for 2FA reset: %v", id, err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}

	res := h.mailboxResource(r.Context(), targetMailbox)
	if !h.authorizer().Can(user, authz.ActionMailboxReset2FA, res) {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}

	oldTotp, _ := h.store.GetTOTPMeta(r.Context(), id)

	if err := h.store.DisableTOTP(r.Context(), id); err != nil {
		log.Printf("Error resetting 2FA for mailbox %d: %v", id, err)
		view.SetFlash(w, "error", trMsg(r, h.cfg, "mailboxes.err_reset_2fa_failed"))
		http.Redirect(w, r, "/mailboxes", http.StatusSeeOther)
		return
	}

	if h.cfg != nil && h.cfg.WebAuthn.Enabled {
		_ = h.store.DeleteAllWebAuthnCredentialsForMailbox(r.Context(), id)
	}
	_ = h.store.DeleteRecoveryCodesForMailbox(r.Context(), id)

	_ = session.DeleteByUserID(id)

	if newTotp, err := h.store.GetTOTPMeta(r.Context(), id); err == nil {
		h.logger.Log(r.Context(), "reset_totp", "totp", id, oldTotp, newTotp)
	}

	view.SetFlash(w, "success", trMsg(r, h.cfg, "mailboxes.flash_reset_2fa", targetMailbox.LocalPart))
	http.Redirect(w, r, "/mailboxes", http.StatusSeeOther)
}

// RevokeAppPasswords allows authorized admins to revoke all active Application Passwords for a mailbox.
func (h *MailboxesHandler) RevokeAppPasswords(w http.ResponseWriter, r *http.Request) {
	user, ok := session.GetUserFromContext(r.Context())
	if !ok {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	id, err := strconv.Atoi(r.PathValue("id"))
	if err != nil || id <= 0 {
		http.Error(w, "Invalid mailbox ID", http.StatusBadRequest)
		return
	}
	targetMailbox, err := h.store.GetMailboxByID(r.Context(), id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			http.NotFound(w, r)
			return
		}
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	res := h.mailboxResource(r.Context(), targetMailbox)
	if !h.authorizer().Can(user, authz.ActionMailboxReset2FA, res) {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}
	revoked, err := h.store.RevokeAllAppPasswordsForMailbox(r.Context(), id)
	if err != nil {
		log.Printf("Error revoking app passwords for mailbox %d: %v", id, err)
		view.SetFlash(w, "error", trMsg(r, h.cfg, "app_passwords.err_revoke_all_failed"))
		http.Redirect(w, r, "/mailboxes", http.StatusSeeOther)
		return
	}
	h.logger.Log(r.Context(), "revoke_all_app_passwords", "mailbox", id, struct{}{}, map[string]any{
		"revoked_count": revoked,
	})
	view.SetFlash(w, "success", trMsg(r, h.cfg, "app_passwords.flash_revoked_all", targetMailbox.LocalPart, revoked))
	http.Redirect(w, r, "/mailboxes", http.StatusSeeOther)
}
