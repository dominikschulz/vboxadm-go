package main

import (
	"strings"
	"testing"
)

func TestExtractQueries_ParsesDocsAndVerifiesByteQuotaRule(t *testing.T) {
	queries, err := ExtractQueries("../../docs")
	if err != nil {
		t.Fatalf("ExtractQueries failed: %v", err)
	}
	if len(queries) == 0 {
		t.Fatal("expected non-empty extracted queries from docs/")
	}

	foundByteQuota := false
	foundAppPwQuery := false
	foundNo2FAFallback := false
	for _, q := range queries {
		if strings.Contains(q, "userdb_quota_rule") {
			if strings.Contains(q, "'M'") {
				t.Errorf("dovecot userdb_quota_rule must not append 'M' to byte quota: %s", q)
			}
			if strings.Contains(q, "CONCAT('*:bytes=', CAST(m.quota AS CHAR))") {
				foundByteQuota = true
			}
		}
		if strings.Contains(q, "app_passwords") && strings.Contains(q, "LEFT('%w', 12)") && strings.Contains(q, "FIND_IN_SET('%s', ap.scopes)") {
			foundAppPwQuery = true
		}
		if strings.Contains(q, "NOT EXISTS") && strings.Contains(q, "totp_secrets") && strings.Contains(q, "webauthn_credentials") {
			foundNo2FAFallback = true
		}
	}
	if !foundByteQuota {
		t.Error("expected dovecot user_query with CONCAT('*:bytes=', CAST(m.quota AS CHAR))")
	}
	if !foundAppPwQuery {
		t.Error("expected pure-SQL app_passwords query in docs/dovecot/dovecot-sql-app-passwords.conf")
	}
	if !foundNo2FAFallback {
		t.Error("expected 2FA-blocking fallback password query in docs/dovecot/dovecot-sql-app-passwords.conf")
	}
}
