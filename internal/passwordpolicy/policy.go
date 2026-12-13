package passwordpolicy

import (
	"fmt"
	"strings"
	"unicode"

	"github.com/dominikschulz/vboxadm-go/internal/config"
)

const DefaultMinLength = 12

// ViolationError describes a password policy validation failure with a localized error key and args.
type ViolationError struct {
	Key  string
	Args []any
	Msg  string
}

func (v *ViolationError) Error() string {
	return v.Msg
}

// EffectiveMinLength returns the configured minimum password length, defaulting to 12.
func EffectiveMinLength(cfg config.PasswordPolicyConfig) int {
	if cfg.MinLength > 0 {
		return cfg.MinLength
	}
	return DefaultMinLength
}

// Validate checks password against cfg, optionally checking for localPart/domain substrings.
func Validate(cfg config.PasswordPolicyConfig, password, localPart, domain string) *ViolationError {
	minLen := EffectiveMinLength(cfg)
	if len([]rune(password)) < minLen {
		return &ViolationError{
			Key:  "password_policy.err_min_length",
			Args: []any{minLen},
			Msg:  fmt.Sprintf("Password must be at least %d characters long.", minLen),
		}
	}

	if cfg.RequireMixedClasses {
		var hasLower, hasUpper, hasDigit, hasSymbol bool
		for _, r := range password {
			switch {
			case unicode.IsLower(r):
				hasLower = true
			case unicode.IsUpper(r):
				hasUpper = true
			case unicode.IsDigit(r):
				hasDigit = true
			default:
				hasSymbol = true
			}
		}
		classes := 0
		if hasLower {
			classes++
		}
		if hasUpper {
			classes++
		}
		if hasDigit {
			classes++
		}
		if hasSymbol {
			classes++
		}
		if classes < 3 {
			return &ViolationError{
				Key: "password_policy.err_mixed_classes",
				Msg: "Password must include at least 3 character classes (uppercase, lowercase, digits, symbols).",
			}
		}
	}

	if cfg.DisallowEmailSubstring() {
		pwLower := strings.ToLower(password)
		lp := strings.ToLower(strings.TrimSpace(localPart))
		dom := strings.ToLower(strings.TrimSpace(domain))
		if len(lp) >= 3 && strings.Contains(pwLower, lp) {
			return &ViolationError{
				Key: "password_policy.err_contains_email",
				Msg: "Password must not contain your email address or username.",
			}
		}
		if len(dom) >= 4 && strings.Contains(pwLower, dom) {
			return &ViolationError{
				Key: "password_policy.err_contains_email",
				Msg: "Password must not contain your email address or domain name.",
			}
		}
	}

	return nil
}
