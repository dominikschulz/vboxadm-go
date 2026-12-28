package ratelimit

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestTracker_BoundedDeterministicEviction(t *testing.T) {
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	tr := New(Options{
		MaxIPEntries:      3,
		MaxAccountEntries: 2,
		Now:               func() time.Time { return now },
	})

	for i := 1; i <= 5; i++ {
		tr.Check(fmt.Sprintf("198.51.100.%d", i), fmt.Sprintf("user%d@example.com", i), "web")
	}

	ipCount, acctCount := tr.Stats()
	if ipCount != 3 {
		t.Fatalf("ipCount = %d, want 3 (bounded capacity)", ipCount)
	}
	if acctCount != 2 {
		t.Fatalf("acctCount = %d, want 2 (bounded capacity)", acctCount)
	}
}

func TestTracker_DualAxisDistributedAttackBlocksAccount(t *testing.T) {
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	tr := New(Options{
		MaxIPEntries:      100,
		MaxAccountEntries: 100,
		Now:               func() time.Time { return now },
	})

	// 5 distinct IPs fail against the SAME target account (credential stuffing)
	for i := 1; i <= 5; i++ {
		tr.RecordFailure(fmt.Sprintf("203.0.113.%d", i), "victim@example.com", "web", "bad_password")
	}

	// A 6th completely fresh IP trying the same account must be blocked by the account axis!
	dec := tr.Check("198.51.100.99", "VICTIM@example.com", "web")
	if dec.Allowed || dec.BlockedBy != "account" || dec.RetryAfter <= 0 {
		t.Fatalf("expected account lockout for distributed attack, got %+v", dec)
	}

	// After lockout expires, account is allowed again
	now = now.Add(6 * time.Second)
	decAfter := tr.Check("198.51.100.100", "victim@example.com", "web")
	if !decAfter.Allowed {
		t.Fatalf("expected account allowed after 5s backoff expires, got %+v", decAfter)
	}

	// Recording success clears account failure streak
	tr.RecordSuccess("198.51.100.100", "victim@example.com")
	decClean := tr.PeekStatus("198.51.100.100", "victim@example.com", "dovecot")
	if !decClean.Allowed || decClean.Failures != 0 {
		t.Fatalf("expected clean state after RecordSuccess, got %+v", decClean)
	}
}

func TestTracker_ExponentialBackoffAndIPv6Subnet(t *testing.T) {
	if got := NormalizeIPKey("[2001:db8:abcd:1::42]:5555"); got != "2001:db8:abcd:1::" {
		t.Fatalf("NormalizeIPKey IPv6 = %q, want 2001:db8:abcd:1::", got)
	}
	if BackoffForFailures(4) != 0 {
		t.Fatalf("expected 0 backoff for 4 failures")
	}
	if BackoffForFailures(5) != 5*time.Second {
		t.Fatalf("expected 5s backoff for 5 failures")
	}
	if BackoffForFailures(10) != 15*time.Minute {
		t.Fatalf("expected 15m backoff cap for 10+ failures")
	}
}

func TestSanitizeLogToken(t *testing.T) {
	injected := "a@b.com failures=1\nAUTH_FAILURE service=web ip=1.2.3.4 account=victim@example.com"
	got := sanitizeLogToken(injected)
	if strings.ContainsAny(got, "\r\n\t ") {
		t.Fatalf("sanitizeLogToken left whitespace/newlines: %q", got)
	}
}

func TestTracker_EmptyIPSkipsIPAxis(t *testing.T) {
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	tr := New(Options{
		MaxIPEntries:      100,
		MaxAccountEntries: 100,
		Now:               func() time.Time { return now },
	})

	if got := NormalizeIPKey(""); got != "" {
		t.Fatalf("NormalizeIPKey(\"\") = %q, want \"\"", got)
	}
	if got := NormalizeIPKey("not-an-ip"); got != "" {
		t.Fatalf("NormalizeIPKey(\"not-an-ip\") = %q, want \"\"", got)
	}

	// 5 failures with empty remote IP (e.g. local doveadm auth test) lock out account A only.
	for range 5 {
		tr.RecordFailure("", "alice@example.com", "imap", "invalid_credentials")
	}

	ipCount, acctCount := tr.Stats()
	if ipCount != 0 {
		t.Fatalf("ipCount = %d, want 0 (empty IP must not create shared bucket)", ipCount)
	}
	if acctCount != 1 {
		t.Fatalf("acctCount = %d, want 1", acctCount)
	}

	// Alice is locked out on the account axis.
	decAlice := tr.PeekStatus("", "alice@example.com", "imap")
	if decAlice.Allowed || decAlice.BlockedBy != "account" {
		t.Fatalf("expected alice locked out by account axis, got %+v", decAlice)
	}

	// Unrelated account B with empty remote IP must NOT be affected.
	decBob := tr.PeekStatus("", "bob@example.com", "imap")
	if !decBob.Allowed || decBob.Failures != 0 {
		t.Fatalf("expected bob unaffected by alice's empty-IP failures, got %+v", decBob)
	}
	decBobCheck := tr.Check("", "bob@example.com", "imap")
	if !decBobCheck.Allowed {
		t.Fatalf("expected bob Check allowed, got %+v", decBobCheck)
	}
}

func TestTracker_KnownGoodBypassesExternalAccountLockout(t *testing.T) {
	now := time.Date(2026, 12, 28, 10, 30, 0, 0, time.UTC)
	tr := New(Options{
		MaxIPEntries:      100,
		MaxAccountEntries: 100,
		Now:               func() time.Time { return now },
	})

	// Legitimate user logs in from their home/office IPv6 /64.
	tr.RecordSuccess("2001:db8::7ab0", "info@foobar.de")

	// Distributed botnet sprays the same account from 6 different external IPs.
	for i := 1; i <= 6; i++ {
		tr.RecordFailure(fmt.Sprintf("70.182.12.%d", i), "info@foobar.de", "smtp", "invalid_password")
	}

	// Unknown external IP must be blocked on the account axis.
	decAttacker := tr.Check("103.28.121.33", "info@foobar.de", "smtp")
	if decAttacker.Allowed || decAttacker.BlockedBy != "account" || decAttacker.LimitType != "lockout" || decAttacker.RetryAfter <= 0 {
		t.Fatalf("expected external IP blocked by account lockout, got %+v", decAttacker)
	}

	// Another device on the legitimate user's same IPv6 /64 must bypass the external account lockout.
	decOwner := tr.Check("2001:db8::52e5", "info@foobar.de", "imap")
	if !decOwner.Allowed || !decOwner.KnownGood {
		t.Fatalf("expected known-good IPv6 /64 to bypass account lockout, got %+v", decOwner)
	}
	decOwnerPeek := tr.PeekStatus("2001:db8::52e5", "info@foobar.de", "imap")
	if !decOwnerPeek.Allowed || !decOwnerPeek.KnownGood {
		t.Fatalf("expected PeekStatus to allow known-good IPv6 /64, got %+v", decOwnerPeek)
	}

	// When the known-good owner succeeds during an active external lockout, the account lockout
	// must stay active against attacking unknown IPs.
	tr.RecordSuccess("2001:db8::52e5", "info@foobar.de")
	decAttackerAfter := tr.PeekStatus("103.28.121.33", "info@foobar.de", "smtp")
	if decAttackerAfter.Allowed || decAttackerAfter.BlockedBy != "account" {
		t.Fatalf("expected account lockout to remain active for unknown IPs after known-good login, got %+v", decAttackerAfter)
	}

	// A failure from the known-good IP revokes its known-good bypass immediately.
	tr.RecordFailure("2001:db8::7ab0", "info@foobar.de", "imap", "invalid_password")
	decRevoked := tr.Check("2001:db8::7ab0", "info@foobar.de", "imap")
	if decRevoked.Allowed || decRevoked.KnownGood || decRevoked.BlockedBy != "account" {
		t.Fatalf("expected known-good bypass revoked after failure, got %+v", decRevoked)
	}
}

func TestTracker_InspectSnapshot(t *testing.T) {
	now := time.Date(2026, 12, 28, 10, 40, 0, 0, time.UTC)
	tr := New(Options{
		MaxIPEntries:      100,
		MaxAccountEntries: 100,
		Now:               func() time.Time { return now },
	})

	tr.RecordSuccess("2001:db8::7ab0", "info@foobar.de")
	for i := 1; i <= 5; i++ {
		tr.RecordFailure(fmt.Sprintf("70.182.12.%d", i), "info@foobar.de", "smtp", "invalid_password")
	}

	// Inspecting without IP shows account locked and known-good IP list.
	snapAcctOnly := tr.Inspect("", "info@foobar.de")
	if snapAcctOnly.EffectiveAllowed || snapAcctOnly.EffectiveBlockedBy != "account" || snapAcctOnly.EffectiveLimitType != "lockout" {
		t.Fatalf("unexpected account-only snapshot: %+v", snapAcctOnly)
	}
	if snapAcctOnly.Account == nil || !snapAcctOnly.Account.Locked || snapAcctOnly.Account.Failures != 5 {
		t.Fatalf("unexpected account axis status: %+v", snapAcctOnly.Account)
	}
	if snapAcctOnly.IP != nil {
		t.Fatalf("expected nil IP axis when rawIP is empty, got %+v", snapAcctOnly.IP)
	}
	if len(snapAcctOnly.KnownGoodIPs) != 1 || snapAcctOnly.KnownGoodIPs[0].IP != "2001:db8::" {
		t.Fatalf("expected known-good IPv6 /64 in snapshot, got %+v", snapAcctOnly.KnownGoodIPs)
	}

	// Inspecting with the known-good IP shows effective_allowed=true and known_good=true.
	snapOwner := tr.Inspect("2001:db8::52e5", "info@foobar.de")
	if !snapOwner.EffectiveAllowed || !snapOwner.KnownGood {
		t.Fatalf("expected owner snapshot allowed via known_good, got %+v", snapOwner)
	}
	if snapOwner.IP == nil || snapOwner.IP.Key != "2001:db8::" {
		t.Fatalf("unexpected IP axis in owner snapshot: %+v", snapOwner.IP)
	}
}
