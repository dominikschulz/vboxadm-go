package authz

import (
	"fmt"
	"path"
	"reflect"
	"strings"

	"github.com/google/cel-go/cel"
	"github.com/google/cel-go/common/types"
	"github.com/google/cel-go/ext"
	"github.com/dominikschulz/vboxadm-go/internal/config"
	"github.com/dominikschulz/vboxadm-go/internal/session"
)

// Canonical action names evaluated by the CEL policy engine.
const (
	ActionDomainNav     = "domain.nav"
	ActionDomainList    = "domain.list"
	ActionDomainListAll = "domain.list_all"
	ActionDomainCreate  = "domain.create"
	ActionDomainEdit    = "domain.edit"
	ActionDomainDelete  = "domain.delete"

	ActionMailboxList            = "mailbox.list"
	ActionMailboxListAll         = "mailbox.list_all"
	ActionMailboxCreate          = "mailbox.create"
	ActionMailboxEdit            = "mailbox.edit"
	ActionMailboxEditAdminFields = "mailbox.edit_admin_fields"
	ActionMailboxEditRoles       = "mailbox.edit_roles"
	ActionMailboxResetPassword   = "mailbox.reset_password"
	ActionMailboxDelete          = "mailbox.delete"
	ActionMailboxReset2FA        = "mailbox.reset_2fa"

	ActionAliasList    = "alias.list"
	ActionAliasListAll = "alias.list_all"
	ActionAliasCreate  = "alias.create"
	ActionAliasEdit    = "alias.edit"
	ActionAliasDelete  = "alias.delete"

	ActionDomainAliasList    = "domain_alias.list"
	ActionDomainAliasListAll = "domain_alias.list_all"
	ActionDomainAliasCreate  = "domain_alias.create"
	ActionDomainAliasEdit    = "domain_alias.edit"
	ActionDomainAliasDelete  = "domain_alias.delete"

	ActionTLSPolicyList   = "tlspolicy.list"
	ActionTLSPolicyCreate = "tlspolicy.create"
	ActionTLSPolicyEdit   = "tlspolicy.edit"
	ActionTLSPolicyDelete = "tlspolicy.delete"

	ActionTrashView           = "trash.view"
	ActionTrashRestoreDomain  = "trash.restore_domain"
	ActionTrashPurgeDomain    = "trash.purge_domain"
	ActionTrashRestoreMailbox = "trash.restore_mailbox"
	ActionTrashPurgeMailbox   = "trash.purge_mailbox"

	ActionLogView    = "log.view"
	ActionLogViewAll = "log.view_all"
)

// Subject represents the authenticated actor exposed as `user` in CEL expressions.
type Subject struct {
	ID             int      `cel:"id"`
	Email          string   `cel:"email"`
	LocalPart      string   `cel:"local_part"`
	Domain         string   `cel:"domain"`
	DomainID       int      `cel:"domain_id"`
	IsSiteAdmin    bool     `cel:"is_site_admin"`
	IsDomainAdmin  bool     `cel:"is_domain_admin"`
	IsAdmin        bool     `cel:"is_admin"`
	Roles          []string `cel:"roles"`
	ManagedDomains []string `cel:"managed_domains"`
}

// Resource represents the target entity exposed as `resource` in CEL expressions.
type Resource struct {
	Type                string `cel:"type"`
	ID                  int    `cel:"id"`
	DomainID            int    `cel:"domain_id"`
	Domain              string `cel:"domain"`
	OwnerID             int    `cel:"owner_id"`
	OwnerEmail          string `cel:"owner_email"`
	TargetIsSiteAdmin   bool   `cel:"target_is_site_admin"`
	TargetIsDomainAdmin bool   `cel:"target_is_domain_admin"`
}

// EnvConfig exposes relevant runtime auth flags as `cfg` in CEL expressions.
type EnvConfig struct {
	EnableRegularUsers bool `cel:"enable_regular_users"`
	EnableTOTP         bool `cel:"enable_totp"`
	EnableWebAuthn     bool `cel:"enable_webauthn"`
}

// ViewPermissions summarizes UI navigation and top-level action capabilities for templates.
type ViewPermissions struct {
	CanNavDomains        bool
	CanNavMailboxes      bool
	CanNavAliases        bool
	CanNavDomainAliases  bool
	CanNavTLSPolicies    bool
	CanNavTrash          bool
	CanNavChangelog      bool
	CanFilterAllDomains  bool
	CanCreateDomain      bool
	CanCreateMailbox     bool
	CanCreateAlias       bool
	CanCreateDomainAlias bool
	CanCreateTLSPolicy   bool
	CanManageTrash       bool
	RoleLabelKey         string
	CustomRoleLabel      string
	RoleBadgeClass       string
}

type compiledRule struct {
	name      string
	effect    string // "allow" or "deny"
	actions   []string
	resources []string
	program   cel.Program
}

// Engine compiles and evaluates CEL authorization rules.
type Engine struct {
	cfg               *config.Config
	env               *cel.Env
	customRules       []compiledRule
	defaultPrograms   map[string]cel.Program
	require2FAProgram cel.Program
	inheritDefaults   bool
}

var defaultActionExpressions = map[string]string{
	// Domains
	ActionDomainNav:     "user.is_site_admin || user.is_domain_admin || size(user.managed_domains) > 0",
	ActionDomainList:    "user.is_site_admin || user.is_domain_admin || size(user.managed_domains) > 0 || cfg.enable_regular_users",
	ActionDomainListAll: "user.is_site_admin",
	ActionDomainCreate:  "user.is_site_admin",
	ActionDomainEdit:    "user.is_site_admin || (user.is_domain_admin && resource.id > 0 && resource.id == user.domain_id) || (resource.domain != '' && resource.domain in user.managed_domains)",
	ActionDomainDelete:  "user.is_site_admin || (user.is_domain_admin && resource.id > 0 && resource.id == user.domain_id) || (resource.domain != '' && resource.domain in user.managed_domains)",

	// Mailboxes
	ActionMailboxList:    "user.is_site_admin || user.is_domain_admin || size(user.managed_domains) > 0 || cfg.enable_regular_users",
	ActionMailboxListAll: "user.is_site_admin",
	ActionMailboxCreate: "user.is_site_admin || ((user.is_domain_admin || size(user.managed_domains) > 0) && " +
		"((resource.domain_id == 0 && resource.domain == '') || " +
		"(user.is_domain_admin && resource.domain_id > 0 && resource.domain_id == user.domain_id) || " +
		"(resource.domain != '' && resource.domain in user.managed_domains)))",
	ActionMailboxEdit: "user.is_site_admin || " +
		"(!resource.target_is_site_admin && ((user.is_domain_admin && resource.domain_id > 0 && resource.domain_id == user.domain_id) || (resource.domain != '' && resource.domain in user.managed_domains))) || " +
		"(cfg.enable_regular_users && user.id > 0 && resource.owner_id == user.id)",
	ActionMailboxEditAdminFields: "user.is_site_admin || " +
		"(!resource.target_is_site_admin && ((user.is_domain_admin && resource.domain_id > 0 && resource.domain_id == user.domain_id) || (resource.domain != '' && resource.domain in user.managed_domains)))",
	ActionMailboxEditRoles: "user.is_site_admin",
	ActionMailboxResetPassword: "user.is_site_admin || " +
		"(!resource.target_is_site_admin && ((user.is_domain_admin && resource.domain_id > 0 && resource.domain_id == user.domain_id) || (resource.domain != '' && resource.domain in user.managed_domains))) || " +
		"(cfg.enable_regular_users && user.id > 0 && resource.owner_id == user.id)",
	ActionMailboxDelete: "user.is_site_admin || " +
		"(!resource.target_is_site_admin && ((user.is_domain_admin && resource.domain_id > 0 && resource.domain_id == user.domain_id) || (resource.domain != '' && resource.domain in user.managed_domains)))",
	ActionMailboxReset2FA: "user.is_site_admin || " +
		"(!resource.target_is_site_admin && ((user.is_domain_admin && resource.domain_id > 0 && resource.domain_id == user.domain_id) || (resource.domain != '' && resource.domain in user.managed_domains)))",

	// Aliases
	ActionAliasList:    "user.is_site_admin || user.is_domain_admin || size(user.managed_domains) > 0 || cfg.enable_regular_users",
	ActionAliasListAll: "user.is_site_admin",
	ActionAliasCreate: "user.is_site_admin || ((user.is_domain_admin || size(user.managed_domains) > 0) && " +
		"((resource.domain_id == 0 && resource.domain == '') || " +
		"(user.is_domain_admin && resource.domain_id > 0 && resource.domain_id == user.domain_id) || " +
		"(resource.domain != '' && resource.domain in user.managed_domains)))",
	ActionAliasEdit:   "user.is_site_admin || (user.is_domain_admin && resource.domain_id > 0 && resource.domain_id == user.domain_id) || (resource.domain != '' && resource.domain in user.managed_domains)",
	ActionAliasDelete: "user.is_site_admin || (user.is_domain_admin && resource.domain_id > 0 && resource.domain_id == user.domain_id) || (resource.domain != '' && resource.domain in user.managed_domains)",

	// Domain Aliases
	ActionDomainAliasList:    "user.is_site_admin || user.is_domain_admin || size(user.managed_domains) > 0",
	ActionDomainAliasListAll: "user.is_site_admin",
	ActionDomainAliasCreate: "user.is_site_admin || ((user.is_domain_admin || size(user.managed_domains) > 0) && " +
		"((resource.domain_id == 0 && resource.domain == '') || " +
		"(user.is_domain_admin && resource.domain_id > 0 && resource.domain_id == user.domain_id) || " +
		"(resource.domain != '' && resource.domain in user.managed_domains)))",
	ActionDomainAliasEdit:   "user.is_site_admin || (user.is_domain_admin && resource.domain_id > 0 && resource.domain_id == user.domain_id) || (resource.domain != '' && resource.domain in user.managed_domains)",
	ActionDomainAliasDelete: "user.is_site_admin || (user.is_domain_admin && resource.domain_id > 0 && resource.domain_id == user.domain_id) || (resource.domain != '' && resource.domain in user.managed_domains)",

	// TLS Policies
	ActionTLSPolicyList:   "user.is_site_admin",
	ActionTLSPolicyCreate: "user.is_site_admin",
	ActionTLSPolicyEdit:   "user.is_site_admin",
	ActionTLSPolicyDelete: "user.is_site_admin",

	// Trash
	ActionTrashView:           "user.is_site_admin",
	ActionTrashRestoreDomain:  "user.is_site_admin",
	ActionTrashPurgeDomain:    "user.is_site_admin",
	ActionTrashRestoreMailbox: "user.is_site_admin",
	ActionTrashPurgeMailbox:   "user.is_site_admin",

	// Audit Log / Changelog
	ActionLogView:    "user.is_site_admin || user.is_domain_admin || size(user.managed_domains) > 0 || cfg.enable_regular_users",
	ActionLogViewAll: "user.is_site_admin",
}

func newCELEnv() (*cel.Env, error) {
	return cel.NewEnv(
		ext.NativeTypes(
			ext.ParseStructTags(true),
			reflect.TypeFor[Subject](),
			reflect.TypeFor[Resource](),
			reflect.TypeFor[EnvConfig](),
		),
		ext.Strings(),
		cel.Variable("user", cel.ObjectType("authz.Subject")),
		cel.Variable("subject", cel.ObjectType("authz.Subject")),
		cel.Variable("action", cel.StringType),
		cel.Variable("resource", cel.ObjectType("authz.Resource")),
		cel.Variable("cfg", cel.ObjectType("authz.EnvConfig")),
	)
}

func compileBoolExpression(env *cel.Env, expr string) (cel.Program, error) {
	ast, issues := env.Compile(expr)
	if issues != nil && issues.Err() != nil {
		return nil, issues.Err()
	}
	if ast.OutputType() != cel.BoolType {
		return nil, fmt.Errorf("CEL expression must evaluate to bool, got %s", ast.OutputType())
	}
	return env.Program(ast, cel.EvalOptions(cel.OptOptimize))
}

// ValidateConfig compiles all custom CEL rules in cfg.Authz to surface syntax/type errors early.
func ValidateConfig(cfg *config.Config) error {
	if cfg == nil {
		return nil
	}
	_, err := New(cfg)
	return err
}

// New constructs and compiles a CEL authorization Engine from cfg.
func New(cfg *config.Config) (*Engine, error) {
	if cfg == nil {
		cfg = &config.Config{}
	}
	env, err := newCELEnv()
	if err != nil {
		return nil, fmt.Errorf("failed to initialize CEL environment: %w", err)
	}

	defaultPrograms := make(map[string]cel.Program, len(defaultActionExpressions))
	for action, expr := range defaultActionExpressions {
		prg, err := compileBoolExpression(env, expr)
		if err != nil {
			return nil, fmt.Errorf("failed to compile built-in CEL policy for %q: %w", action, err)
		}
		defaultPrograms[action] = prg
	}

	customRules := make([]compiledRule, 0, len(cfg.Authz.Rules))
	for i, r := range cfg.Authz.Rules {
		ruleName := strings.TrimSpace(r.Name)
		if ruleName == "" {
			ruleName = fmt.Sprintf("rule#%d", i+1)
		}
		effect := strings.ToLower(strings.TrimSpace(r.Effect))
		if effect == "" {
			effect = "allow"
		}
		if effect != "allow" && effect != "deny" {
			return nil, fmt.Errorf("authz rule %q has invalid effect %q (expected \"allow\" or \"deny\")", ruleName, r.Effect)
		}
		expr := strings.TrimSpace(r.Expression)
		if expr == "" {
			return nil, fmt.Errorf("authz rule %q has empty CEL expression", ruleName)
		}
		prg, err := compileBoolExpression(env, expr)
		if err != nil {
			return nil, fmt.Errorf("authz rule %q invalid CEL expression: %w", ruleName, err)
		}
		var actions []string
		for _, a := range r.Actions {
			if trimmed := strings.TrimSpace(a); trimmed != "" {
				actions = append(actions, strings.ToLower(trimmed))
			}
		}
		var resources []string
		for _, res := range r.Resources {
			if trimmed := strings.TrimSpace(res); trimmed != "" {
				resources = append(resources, strings.ToLower(trimmed))
			}
		}
		customRules = append(customRules, compiledRule{
			name:      ruleName,
			effect:    effect,
			actions:   actions,
			resources: resources,
			program:   prg,
		})
	}

	var req2FAPrg cel.Program
	if expr := strings.TrimSpace(cfg.Auth.Require2FACEL); expr != "" {
		req2FAPrg, err = compileBoolExpression(env, expr)
		if err != nil {
			return nil, fmt.Errorf("auth.require_2fa_cel invalid CEL expression: %w", err)
		}
	}

	return &Engine{
		cfg:               cfg,
		env:               env,
		customRules:       customRules,
		defaultPrograms:   defaultPrograms,
		require2FAProgram: req2FAPrg,
		inheritDefaults:   cfg.Authz.InheritDefaultPolicies(),
	}, nil
}

// Requires2FA evaluates whether mandatory 2FA applies to session user u,
// combining per-domain require_2fa, auth.require_2fa policy, and optional auth.require_2fa_cel.
func (e *Engine) Requires2FA(u session.SessionData, domainRequire2FA bool) bool {
	if e == nil || e.cfg == nil {
		return domainRequire2FA
	}
	if !e.cfg.Auth.EnableTOTP && !e.cfg.WebAuthn.Enabled {
		// Never enforce 2FA if no 2FA mechanism is enabled on the server.
		return false
	}
	if domainRequire2FA {
		return true
	}

	sub := e.BuildSubject(u)
	switch strings.ToLower(strings.TrimSpace(e.cfg.Auth.Require2FA)) {
	case "all":
		return true
	case "admins":
		if sub.IsSiteAdmin || sub.IsDomainAdmin || len(sub.ManagedDomains) > 0 {
			return true
		}
	case "site_admins":
		if sub.IsSiteAdmin {
			return true
		}
	}

	if e.require2FAProgram != nil {
		vars := map[string]any{
			"user":     sub,
			"subject":  sub,
			"action":   "auth.require_2fa",
			"resource": Resource{Type: "domain", DomainID: u.DomainID, Domain: sub.Domain},
			"cfg": EnvConfig{
				EnableRegularUsers: e.cfg.Auth.EnableRegularUsers,
				EnableTOTP:         e.cfg.Auth.EnableTOTP,
				EnableWebAuthn:     e.cfg.WebAuthn.Enabled,
			},
		}
		if evalProgramBool(e.require2FAProgram, vars) {
			return true
		}
	}
	return false
}

// NewDefault creates an Engine from cfg, falling back to default policies if cfg is nil or has uncompiled rules.
func NewDefault(cfg *config.Config) *Engine {
	eng, err := New(cfg)
	if err == nil {
		return eng
	}
	fallbackCfg := &config.Config{}
	if cfg != nil {
		fallbackCfg.Auth = cfg.Auth
		fallbackCfg.WebAuthn = cfg.WebAuthn
	}
	fallback, _ := New(fallbackCfg)
	return fallback
}

func subjectMatchesPattern(email, domain, pattern string) bool {
	p := strings.ToLower(strings.TrimSpace(pattern))
	if p == "" || email == "" {
		return false
	}
	if p == email {
		return true
	}
	if strings.HasPrefix(p, "*@") && domain != "" && p[2:] == domain {
		return true
	}
	return false
}

// BuildSubject builds the CEL Subject struct for a session user, enriching roles and managed domains from config.
func (e *Engine) BuildSubject(u session.SessionData) Subject {
	email := strings.ToLower(strings.TrimSpace(u.Email))
	localPart, domain := "", ""
	if parts := strings.SplitN(email, "@", 2); len(parts) == 2 {
		localPart = parts[0]
		domain = parts[1]
	}

	var roles []string
	seenRoles := make(map[string]bool)
	addRole := func(r string) {
		r = strings.ToLower(strings.TrimSpace(r))
		if r != "" && !seenRoles[r] {
			seenRoles[r] = true
			roles = append(roles, r)
		}
	}

	if u.IsSiteAdmin {
		addRole("site_admin")
	}
	if u.IsDomainAdmin {
		addRole("domain_admin")
	}
	if u.UserID > 0 || email != "" {
		addRole("user")
	}

	if e != nil && e.cfg != nil {
		for roleName, members := range e.cfg.Authz.RoleBindings {
			for _, member := range members {
				if subjectMatchesPattern(email, domain, member) {
					addRole(roleName)
					break
				}
			}
		}
	}

	var managed []string
	seenDomains := make(map[string]bool)
	addDomain := func(d string) {
		d = strings.ToLower(strings.TrimSpace(d))
		if d != "" && !seenDomains[d] {
			seenDomains[d] = true
			managed = append(managed, d)
		}
	}
	if u.IsDomainAdmin && domain != "" {
		addDomain(domain)
	}
	if e != nil && e.cfg != nil {
		for subjectKey, doms := range e.cfg.Authz.MultiDomainAdmins {
			if subjectMatchesPattern(email, domain, subjectKey) {
				for _, d := range doms {
					addDomain(d)
				}
			}
		}
	}
	if roles == nil {
		roles = []string{}
	}
	if managed == nil {
		managed = []string{}
	}

	return Subject{
		ID:             u.UserID,
		Email:          email,
		LocalPart:      localPart,
		Domain:         domain,
		DomainID:       u.DomainID,
		IsSiteAdmin:    u.IsSiteAdmin,
		IsDomainAdmin:  u.IsDomainAdmin,
		IsAdmin:        u.IsSiteAdmin || u.IsDomainAdmin || len(managed) > 0,
		Roles:          roles,
		ManagedDomains: managed,
	}
}

// CustomRoles returns any custom role names assigned to u via config.yml role_bindings.
func (e *Engine) CustomRoles(u session.SessionData) []string {
	sub := e.BuildSubject(u)
	var out []string
	for _, r := range sub.Roles {
		if r != "site_admin" && r != "domain_admin" && r != "user" {
			out = append(out, r)
		}
	}
	return out
}

// ManagedDomains returns the lowercase domain names explicitly managed by u (for Domain Admins / Multi-Domain Admins).
func (e *Engine) ManagedDomains(u session.SessionData) []string {
	return e.BuildSubject(u).ManagedDomains
}

// HasExtraManagedDomains reports whether u manages additional domains beyond their primary DomainID.
func (e *Engine) HasExtraManagedDomains(u session.SessionData) bool {
	sub := e.BuildSubject(u)
	if len(sub.ManagedDomains) == 0 {
		return false
	}
	if u.IsDomainAdmin && len(sub.ManagedDomains) == 1 && sub.ManagedDomains[0] == sub.Domain {
		return false
	}
	return true
}

func matchesSelector(patterns []string, value string) bool {
	if len(patterns) == 0 {
		return true
	}
	val := strings.ToLower(strings.TrimSpace(value))
	for _, pat := range patterns {
		if pat == "*" || pat == val {
			return true
		}
		if matched, err := path.Match(pat, val); err == nil && matched {
			return true
		}
	}
	return false
}

func evalProgramBool(prg cel.Program, vars map[string]any) bool {
	out, _, err := prg.Eval(vars)
	if err != nil {
		return false
	}
	b, ok := out.(types.Bool)
	return ok && bool(b)
}

// Can evaluates whether session user u is permitted to perform action on res.
// Evaluation order:
//  1. Unauthenticated subjects (UserID <= 0 and Email == "") are always denied.
//  2. Matching custom "deny" rules take highest precedence.
//  3. Matching custom "allow" rules grant access.
//  4. Built-in default CEL policy for action is evaluated when inherit_defaults is true.
func (e *Engine) Can(u session.SessionData, action string, res Resource) bool {
	if e == nil {
		return false
	}
	if u.UserID <= 0 && strings.TrimSpace(u.Email) == "" && !u.IsSiteAdmin && !u.IsDomainAdmin {
		return false
	}

	sub := e.BuildSubject(u)
	normRes := Resource{
		Type:                strings.ToLower(strings.TrimSpace(res.Type)),
		ID:                  res.ID,
		DomainID:            res.DomainID,
		Domain:              strings.ToLower(strings.TrimSpace(res.Domain)),
		OwnerID:             res.OwnerID,
		OwnerEmail:          strings.ToLower(strings.TrimSpace(res.OwnerEmail)),
		TargetIsSiteAdmin:   res.TargetIsSiteAdmin,
		TargetIsDomainAdmin: res.TargetIsDomainAdmin,
	}
	normAction := strings.ToLower(strings.TrimSpace(action))
	if normRes.Type == "" {
		if idx := strings.IndexByte(normAction, '.'); idx > 0 {
			normRes.Type = normAction[:idx]
		}
	}

	envCfg := EnvConfig{}
	if e.cfg != nil {
		envCfg.EnableRegularUsers = e.cfg.Auth.EnableRegularUsers
		envCfg.EnableTOTP = e.cfg.Auth.EnableTOTP
		envCfg.EnableWebAuthn = e.cfg.WebAuthn.Enabled
	}

	vars := map[string]any{
		"user":     sub,
		"subject":  sub,
		"action":   normAction,
		"resource": normRes,
		"cfg":      envCfg,
	}

	// 1. Explicit custom deny rules always win.
	for _, r := range e.customRules {
		if r.effect != "deny" {
			continue
		}
		if !matchesSelector(r.actions, normAction) || !matchesSelector(r.resources, normRes.Type) {
			continue
		}
		if evalProgramBool(r.program, vars) {
			return false
		}
	}

	// 2. Explicit custom allow rules.
	for _, r := range e.customRules {
		if r.effect != "allow" {
			continue
		}
		if !matchesSelector(r.actions, normAction) || !matchesSelector(r.resources, normRes.Type) {
			continue
		}
		if evalProgramBool(r.program, vars) {
			return true
		}
	}

	// 3. Built-in default CEL rules.
	if e.inheritDefaults {
		if prg, ok := e.defaultPrograms[normAction]; ok {
			return evalProgramBool(prg, vars)
		}
	}

	return false
}

// ViewPermissions computes template navigation and action capabilities for u.
func (e *Engine) ViewPermissions(u session.SessionData) ViewPermissions {
	if e == nil {
		return ViewPermissions{
			RoleLabelKey:   "role.user",
			RoleBadgeClass: "user-badge",
		}
	}
	sub := e.BuildSubject(u)

	roleKey := "role.user"
	customRole := ""
	badgeClass := "user-badge"
	switch {
	case u.IsSiteAdmin:
		roleKey = "role.site_admin"
		badgeClass = "admin-badge"
	case u.IsDomainAdmin || len(sub.ManagedDomains) > 0:
		roleKey = "role.domain_admin"
		badgeClass = "domain-badge"
	default:
		if custom := e.CustomRoles(u); len(custom) > 0 {
			customRole = strings.ToUpper(custom[0][:1]) + custom[0][1:]
			badgeClass = "domain-badge"
		}
	}

	canDomainAll := e.Can(u, ActionDomainListAll, Resource{Type: "domain"})
	canMailboxAll := e.Can(u, ActionMailboxListAll, Resource{Type: "mailbox"})
	canAliasAll := e.Can(u, ActionAliasListAll, Resource{Type: "alias"})
	canDomainAliasAll := e.Can(u, ActionDomainAliasListAll, Resource{Type: "domain_alias"})
	canLogAll := e.Can(u, ActionLogViewAll, Resource{Type: "log"})

	return ViewPermissions{
		CanNavDomains:        e.Can(u, ActionDomainNav, Resource{Type: "domain"}) || canDomainAll,
		CanNavMailboxes:      e.Can(u, ActionMailboxList, Resource{Type: "mailbox"}) || canMailboxAll,
		CanNavAliases:        e.Can(u, ActionAliasList, Resource{Type: "alias"}) || canAliasAll,
		CanNavDomainAliases:  e.Can(u, ActionDomainAliasList, Resource{Type: "domain_alias"}) || canDomainAliasAll,
		CanNavTLSPolicies:    e.Can(u, ActionTLSPolicyList, Resource{Type: "tlspolicy"}),
		CanNavTrash:          e.Can(u, ActionTrashView, Resource{Type: "trash"}),
		CanNavChangelog:      e.Can(u, ActionLogView, Resource{Type: "log"}) || canLogAll,
		CanFilterAllDomains:  canDomainAll || canMailboxAll || len(sub.ManagedDomains) > 1,
		CanCreateDomain:      e.Can(u, ActionDomainCreate, Resource{Type: "domain"}),
		CanCreateMailbox:     e.Can(u, ActionMailboxCreate, Resource{Type: "mailbox"}),
		CanCreateAlias:       e.Can(u, ActionAliasCreate, Resource{Type: "alias"}),
		CanCreateDomainAlias: e.Can(u, ActionDomainAliasCreate, Resource{Type: "domain_alias"}),
		CanCreateTLSPolicy:   e.Can(u, ActionTLSPolicyCreate, Resource{Type: "tlspolicy"}),
		CanManageTrash:       e.Can(u, ActionTrashRestoreDomain, Resource{Type: "trash"}) || e.Can(u, ActionTrashRestoreMailbox, Resource{Type: "trash"}),
		RoleLabelKey:         roleKey,
		CustomRoleLabel:      customRole,
		RoleBadgeClass:       badgeClass,
	}
}

// LandingURL returns the best post-login destination URL for u based on CEL permissions.
func (e *Engine) LandingURL(u session.SessionData) string {
	perms := e.ViewPermissions(u)
	switch {
	case perms.CanNavDomains:
		return "/domains"
	case e.Can(u, ActionMailboxListAll, Resource{Type: "mailbox"}):
		return "/mailboxes"
	case u.UserID > 0:
		return fmt.Sprintf("/mailboxes/edit/%d", u.UserID)
	default:
		return "/domains"
	}
}
