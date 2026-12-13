package passwordpolicy

import (
	"testing"

	"github.com/dominikschulz/vboxadm-go/internal/config"
)

func TestValidate_DefaultAndCustomPolicies(t *testing.T) {
	def := config.PasswordPolicyConfig{}

	if v := Validate(def, "short123", "alice", "example.com"); v == nil || v.Key != "password_policy.err_min_length" {
		t.Fatalf("expected min_length violation for short password, got %v", v)
	}
	if v := Validate(def, "MyAlicePassword99!", "alice", "example.com"); v == nil || v.Key != "password_policy.err_contains_email" {
		t.Fatalf("expected contains_email violation when local_part appears in password, got %v", v)
	}
	if v := Validate(def, "SuperSecretExample.Com!", "bob", "example.com"); v == nil || v.Key != "password_policy.err_contains_email" {
		t.Fatalf("expected contains_email violation when domain appears in password, got %v", v)
	}
	if v := Validate(def, "correct-horse-battery-staple", "alice", "example.com"); v != nil {
		t.Fatalf("expected strong passphrase to pass default policy, got %v", v)
	}

	strict := config.PasswordPolicyConfig{
		MinLength:           14,
		RequireMixedClasses: true,
	}
	if v := Validate(strict, "alllowercasepassword", "alice", "example.com"); v == nil || v.Key != "password_policy.err_mixed_classes" {
		t.Fatalf("expected mixed_classes violation, got %v", v)
	}
	if v := Validate(strict, "ValidStr0ngPass!", "alice", "example.com"); v != nil {
		t.Fatalf("expected valid strict password to pass, got %v", v)
	}
}
