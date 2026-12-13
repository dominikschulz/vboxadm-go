package authz

import (
	"testing"

	"github.com/dominikschulz/vboxadm-go/internal/config"
	"github.com/dominikschulz/vboxadm-go/internal/session"
)

func TestDefaultRBACPolicies(t *testing.T) {
	cfg := &config.Config{}
	cfg.Auth.EnableRegularUsers = true
	cfg.Auth.EnableTOTP = true

	eng, err := New(cfg)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	siteAdmin := session.SessionData{UserID: 1, Email: "root@example.com", DomainID: 10, IsSiteAdmin: true}
	domainAdmin := session.SessionData{UserID: 2, Email: "admin@example.com", DomainID: 10, IsDomainAdmin: true}
	regularUser := session.SessionData{UserID: 3, Email: "alice@example.com", DomainID: 10}
	unauth := session.SessionData{}

	if eng.Can(unauth, ActionDomainList, Resource{Type: "domain"}) {
		t.Errorf("unauthenticated user should never be allowed")
	}

	// Site Admin checks
	for _, action := range []string{
		ActionDomainCreate, ActionDomainEdit, ActionDomainDelete, ActionDomainListAll,
		ActionMailboxCreate, ActionMailboxEditRoles, ActionMailboxDelete, ActionMailboxReset2FA,
		ActionTLSPolicyList, ActionTLSPolicyCreate, ActionTrashView, ActionTrashPurgeDomain,
	} {
		if !eng.Can(siteAdmin, action, Resource{DomainID: 99, TargetIsSiteAdmin: true}) {
			t.Errorf("SiteAdmin expected allow for %s", action)
		}
	}

	// Domain Admin checks
	if eng.Can(domainAdmin, ActionDomainCreate, Resource{Type: "domain"}) {
		t.Errorf("DomainAdmin must not create domains")
	}
	if !eng.Can(domainAdmin, ActionDomainEdit, Resource{Type: "domain", ID: 10, Domain: "example.com"}) {
		t.Errorf("DomainAdmin should edit own domain")
	}
	if eng.Can(domainAdmin, ActionDomainEdit, Resource{Type: "domain", ID: 99, Domain: "other.org"}) {
		t.Errorf("DomainAdmin must not edit foreign domain")
	}
	if !eng.Can(domainAdmin, ActionMailboxEdit, Resource{Type: "mailbox", ID: 3, DomainID: 10, OwnerID: 3}) {
		t.Errorf("DomainAdmin should edit regular mailbox in own domain")
	}
	if eng.Can(domainAdmin, ActionMailboxEdit, Resource{Type: "mailbox", ID: 1, DomainID: 10, TargetIsSiteAdmin: true}) {
		t.Errorf("DomainAdmin must NEVER edit SiteAdmin mailbox even in own domain")
	}
	if eng.Can(domainAdmin, ActionMailboxDelete, Resource{Type: "mailbox", ID: 1, DomainID: 10, TargetIsSiteAdmin: true}) {
		t.Errorf("DomainAdmin must NEVER delete SiteAdmin mailbox")
	}
	if eng.Can(domainAdmin, ActionMailboxReset2FA, Resource{Type: "mailbox", ID: 1, DomainID: 10, TargetIsSiteAdmin: true}) {
		t.Errorf("DomainAdmin must NEVER reset 2FA of SiteAdmin mailbox")
	}
	if eng.Can(domainAdmin, ActionMailboxEditRoles, Resource{Type: "mailbox", DomainID: 10}) {
		t.Errorf("DomainAdmin must not edit admin role flags")
	}
	if eng.Can(domainAdmin, ActionTLSPolicyList, Resource{Type: "tlspolicy"}) {
		t.Errorf("DomainAdmin must not access global TLS policies by default")
	}
	if eng.Can(domainAdmin, ActionTrashView, Resource{Type: "trash"}) {
		t.Errorf("DomainAdmin must not access global Trash by default")
	}

	// Regular user self-service checks
	if !eng.Can(regularUser, ActionMailboxEdit, Resource{Type: "mailbox", ID: 3, DomainID: 10, OwnerID: 3}) {
		t.Errorf("Regular user should edit own mailbox when enable_regular_users is true")
	}
	if eng.Can(regularUser, ActionMailboxEdit, Resource{Type: "mailbox", ID: 2, DomainID: 10, OwnerID: 2}) {
		t.Errorf("Regular user must not edit another user's mailbox")
	}
	if eng.Can(regularUser, ActionMailboxEditAdminFields, Resource{Type: "mailbox", ID: 3, DomainID: 10, OwnerID: 3}) {
		t.Errorf("Regular user must not edit admin fields on own mailbox")
	}
	if eng.Can(regularUser, ActionDomainNav, Resource{Type: "domain"}) {
		t.Errorf("Regular user should not see Domains nav link by default")
	}
}

func TestCustomCELRolesAuditorHelpdeskAndMultiDomain(t *testing.T) {
	cfg := &config.Config{
		Authz: config.AuthzConfig{
			RoleBindings: map[string][]string{
				"auditor":  {"auditor@example.com"},
				"helpdesk": {"*@support.example.com"},
			},
			MultiDomainAdmins: map[string][]string{
				"ops@example.com": {"example.com", "subsidiary.org"},
			},
			Rules: []config.AuthzRuleConfig{
				{
					Name:   "readonly-auditor",
					Effect: "allow",
					Actions: []string{
						"*.list", "*.list_all", "domain.nav", "trash.view", "log.view", "log.view_all",
					},
					Expression: "'auditor' in user.roles",
				},
				{
					Name:       "helpdesk-reset",
					Effect:     "allow",
					Actions:    []string{ActionMailboxList, ActionMailboxListAll, ActionMailboxResetPassword, ActionMailboxReset2FA},
					Expression: "'helpdesk' in user.roles && !resource.target_is_site_admin",
				},
				{
					Name:       "freeze-subsidiary-deletes",
					Effect:     "deny",
					Actions:    []string{"*.delete"},
					Expression: "resource.domain == 'frozen.example.org'",
				},
			},
		},
	}

	eng, err := New(cfg)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	// 1. Read-only Auditor
	auditor := session.SessionData{UserID: 50, Email: "auditor@example.com", DomainID: 10}
	if !eng.Can(auditor, ActionDomainListAll, Resource{Type: "domain"}) {
		t.Errorf("auditor should be allowed domain.list_all")
	}
	if !eng.Can(auditor, ActionTLSPolicyList, Resource{Type: "tlspolicy"}) {
		t.Errorf("auditor should be allowed tlspolicy.list via *.list glob")
	}
	if !eng.Can(auditor, ActionTrashView, Resource{Type: "trash"}) {
		t.Errorf("auditor should be allowed trash.view")
	}
	if eng.Can(auditor, ActionDomainCreate, Resource{Type: "domain"}) ||
		eng.Can(auditor, ActionMailboxEdit, Resource{Type: "mailbox", ID: 10, DomainID: 10}) ||
		eng.Can(auditor, ActionTrashPurgeDomain, Resource{Type: "trash"}) {
		t.Errorf("auditor must be denied all mutating actions")
	}

	// 2. Helpdesk role (matched via *@support.example.com wildcard)
	agent := session.SessionData{UserID: 60, Email: "tier1@support.example.com", DomainID: 20}
	if !eng.Can(agent, ActionMailboxResetPassword, Resource{Type: "mailbox", ID: 99, DomainID: 10}) {
		t.Errorf("helpdesk should be allowed to reset regular user password")
	}
	if !eng.Can(agent, ActionMailboxReset2FA, Resource{Type: "mailbox", ID: 99, DomainID: 10}) {
		t.Errorf("helpdesk should be allowed to reset regular user 2FA")
	}
	if eng.Can(agent, ActionMailboxResetPassword, Resource{Type: "mailbox", ID: 1, DomainID: 10, TargetIsSiteAdmin: true}) {
		t.Errorf("helpdesk must NOT reset SiteAdmin password")
	}
	if eng.Can(agent, ActionMailboxDelete, Resource{Type: "mailbox", ID: 99, DomainID: 10}) {
		t.Errorf("helpdesk must NOT delete mailboxes")
	}

	// 3. Multi-domain admin
	multiAdmin := session.SessionData{UserID: 70, Email: "ops@example.com", DomainID: 10}
	if !eng.Can(multiAdmin, ActionMailboxCreate, Resource{Type: "mailbox", Domain: "subsidiary.org"}) {
		t.Errorf("multi-domain admin should create mailbox in subsidiary.org")
	}
	if !eng.Can(multiAdmin, ActionAliasEdit, Resource{Type: "alias", Domain: "subsidiary.org"}) {
		t.Errorf("multi-domain admin should edit alias in subsidiary.org")
	}
	if eng.Can(multiAdmin, ActionAliasEdit, Resource{Type: "alias", Domain: "unmanaged.org"}) {
		t.Errorf("multi-domain admin must not edit alias in unmanaged.org")
	}

	// 4. Explicit deny overrides SiteAdmin allow
	siteAdmin := session.SessionData{UserID: 1, Email: "root@example.com", DomainID: 10, IsSiteAdmin: true}
	if eng.Can(siteAdmin, ActionMailboxDelete, Resource{Type: "mailbox", Domain: "frozen.example.org"}) {
		t.Errorf("explicit deny rule must override SiteAdmin allow")
	}
}

func TestInvalidCELRuleFailsCompilation(t *testing.T) {
	badExprCfg := &config.Config{
		Authz: config.AuthzConfig{
			Rules: []config.AuthzRuleConfig{
				{
					Name:       "typo-field",
					Effect:     "allow",
					Expression: "user.non_existent_field == true",
				},
			},
		},
	}
	if _, err := New(badExprCfg); err == nil {
		t.Fatalf("expected error for unknown CEL struct field, got nil")
	}

	nonBoolCfg := &config.Config{
		Authz: config.AuthzConfig{
			Rules: []config.AuthzRuleConfig{
				{
					Name:       "non-bool",
					Effect:     "allow",
					Expression: "user.email",
				},
			},
		},
	}
	if _, err := New(nonBoolCfg); err == nil {
		t.Fatalf("expected error for non-boolean CEL output type, got nil")
	}
}

func TestEngine_Requires2FA_PoliciesAndCEL(t *testing.T) {
	siteAdmin := session.SessionData{UserID: 1, DomainID: 1, Email: "root@example.com", IsSiteAdmin: true}
	domAdmin := session.SessionData{UserID: 2, DomainID: 1, Email: "dom@example.com", IsDomainAdmin: true}
	regular := session.SessionData{UserID: 3, DomainID: 1, Email: "user@corp.example"}

	// 1. Disabled if neither TOTP nor WebAuthn is enabled
	cfgNone := &config.Config{}
	cfgNone.Auth.Require2FA = "all"
	eNone, err := New(cfgNone)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if eNone.Requires2FA(siteAdmin, true) {
		t.Fatal("expected Requires2FA=false when neither TOTP nor WebAuthn is enabled")
	}

	// 2. site_admins policy
	cfgSA := &config.Config{}
	cfgSA.Auth.EnableTOTP = true
	cfgSA.Auth.Require2FA = "site_admins"
	eSA, _ := New(cfgSA)
	if !eSA.Requires2FA(siteAdmin, false) || eSA.Requires2FA(domAdmin, false) || eSA.Requires2FA(regular, false) {
		t.Fatal("site_admins policy mismatch")
	}
	if !eSA.Requires2FA(regular, true) {
		t.Fatal("per-domain require_2fa should enforce 2FA for regular user")
	}

	// 3. admins policy
	cfgAdm := &config.Config{}
	cfgAdm.WebAuthn.Enabled = true
	cfgAdm.Auth.Require2FA = "admins"
	eAdm, _ := New(cfgAdm)
	if !eAdm.Requires2FA(siteAdmin, false) || !eAdm.Requires2FA(domAdmin, false) || eAdm.Requires2FA(regular, false) {
		t.Fatal("admins policy mismatch")
	}

	// 4. Custom CEL expression
	cfgCEL := &config.Config{}
	cfgCEL.Auth.EnableTOTP = true
	cfgCEL.Auth.Require2FA = "off"
	cfgCEL.Auth.Require2FACEL = `user.domain == "corp.example"`
	eCEL, err := New(cfgCEL)
	if err != nil {
		t.Fatalf("New CEL require_2fa: %v", err)
	}
	if !eCEL.Requires2FA(regular, false) || eCEL.Requires2FA(domAdmin, false) {
		t.Fatal("require_2fa_cel evaluation mismatch")
	}
}
