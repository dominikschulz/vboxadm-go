package model

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestSensitiveFieldsOmittedFromJSON(t *testing.T) {
	mb := Mailbox{
		ID:        1,
		LocalPart: "alice",
		Password:  "{ARGON2ID}$argon2id$v=19$m=65536,t=3,p=4$secret$hash",
	}
	mbBytes, err := json.Marshal(mb)
	if err != nil {
		t.Fatalf("json.Marshal(Mailbox): %v", err)
	}
	if strings.Contains(string(mbBytes), "ARGON2ID") || strings.Contains(string(mbBytes), "Password") {
		t.Fatalf("Mailbox JSON leaked Password field: %s", string(mbBytes))
	}

	totp := TOTPSecret{
		ID:        1,
		MailboxID: 1,
		Secret:    "ENCRYPTED_TOTP_SECRET_VALUE",
		IsActive:  true,
	}
	totpBytes, err := json.Marshal(totp)
	if err != nil {
		t.Fatalf("json.Marshal(TOTPSecret): %v", err)
	}
	if strings.Contains(string(totpBytes), "ENCRYPTED_TOTP_SECRET_VALUE") || strings.Contains(string(totpBytes), `"Secret"`) {
		t.Fatalf("TOTPSecret JSON leaked Secret field: %s", string(totpBytes))
	}
}

func TestValidateDomainName(t *testing.T) {
	valid := []string{"example.com", "sub.example.co.uk", "xn--bcher-kva.example", "a-b.c1.org"}
	for _, d := range valid {
		if err := ValidateDomainName(d); err != nil {
			t.Errorf("ValidateDomainName(%q) unexpected error: %v", d, err)
		}
	}
	invalid := []string{
		"", "localhost", "../etc", "example.com/../../etc", "a\\b.com",
		"-bad.com", "bad-.com", "exa mple.com", "a..b.com", "a@b.com", "bad.com\n",
	}
	for _, d := range invalid {
		if err := ValidateDomainName(d); err == nil {
			t.Errorf("ValidateDomainName(%q) expected error, got nil", d)
		}
	}
}

func TestValidateLocalPart(t *testing.T) {
	valid := []string{"alice", "alice.smith", "user+tag", "first_last-1", "a%b=c"}
	for _, lp := range valid {
		if err := ValidateLocalPart(lp); err != nil {
			t.Errorf("ValidateLocalPart(%q) unexpected error: %v", lp, err)
		}
	}
	invalid := []string{
		"", ".", "..", "../victim", "../../other.com/victim", "a/b", "a\\b",
		".leading", "trailing.", "a..b", "has space", "a@b", "bad\nline",
	}
	for _, lp := range invalid {
		if err := ValidateLocalPart(lp); err == nil {
			t.Errorf("ValidateLocalPart(%q) expected error, got nil", lp)
		}
	}
}
