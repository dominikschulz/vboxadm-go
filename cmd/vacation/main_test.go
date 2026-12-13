package main

import (
	"database/sql"
	"net/mail"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/dominikschulz/vboxadm-go/internal/model"
	"github.com/dominikschulz/vboxadm-go/internal/store"
)

func TestParseRecipient(t *testing.T) {
	local, dom, err := parseRecipient("alice#example.com@autoreply.domain.tld")
	if err != nil || local != "alice" || dom != "example.com" {
		t.Fatalf("unexpected parseRecipient result: local=%q dom=%q err=%v", local, dom, err)
	}

	for _, bad := range []string{
		"alice@example.com",
		"alice#example.com\r\nBcc:evil@attacker.tld@autoreply.domain.tld",
		"#example.com@autoreply.domain.tld",
		"alice#@autoreply.domain.tld",
		"-option#example.com@autoreply.domain.tld",
	} {
		if _, _, err := parseRecipient(bad); err == nil {
			t.Errorf("expected error for invalid recipient %q", bad)
		}
	}
}

func TestBuildAndSendVacationEmail_PreventsHeaderInjectionAndUsesExplicitRecipient(t *testing.T) {
	v := &model.Mailbox{
		VacationIsOn:    true,
		VacationSubject: "Out of Office\r\nBcc: victim@target.example\nX-Injected: pwned",
		VacationBody:    "I am away until Monday.\n.\nThanks!",
	}

	msg, err := buildVacationMessage("alice@example.com", "sender@client.example", v)
	if err != nil {
		t.Fatalf("buildVacationMessage failed: %v", err)
	}

	// Ensure injected Bcc / X-Injected did NOT create new header lines.
	parts := strings.SplitN(msg, "\n\n", 2)
	if len(parts) != 2 {
		t.Fatalf("expected headers and body separated by blank line, got:\n%s", msg)
	}
	headers := parts[0]
	for line := range strings.SplitSeq(headers, "\n") {
		if strings.HasPrefix(strings.ToLower(line), "bcc:") || strings.HasPrefix(strings.ToLower(line), "x-injected:") {
			t.Fatalf("CRLF header injection succeeded in headers:\n%s", headers)
		}
	}
	for _, required := range []string{
		"Content-Type: text/plain; charset=UTF-8",
		"Auto-Submitted: auto-replied",
		"X-Loop: alice@example.com",
	} {
		if !strings.Contains(headers, required) {
			t.Errorf("missing header %q in:\n%s", required, headers)
		}
	}

	// Verify sendVacationEmail invokes sendmail with `-i -f "" -- <sender>` (never `-t`)
	tmpDir := t.TempDir()
	argsFile := filepath.Join(tmpDir, "args.txt")
	stdinFile := filepath.Join(tmpDir, "stdin.txt")
	fakeSendmail := filepath.Join(tmpDir, "fake-sendmail.sh")
	script := "#!/bin/sh\nprintf '%s\\n' \"$@\" > " + argsFile + "\ncat > " + stdinFile + "\n"
	if err := os.WriteFile(fakeSendmail, []byte(script), 0o755); err != nil {
		t.Fatalf("WriteFile fakeSendmail: %v", err)
	}

	origSendmail := sendmailBin
	sendmailBin = fakeSendmail
	t.Cleanup(func() { sendmailBin = origSendmail })

	if err := sendVacationEmail("alice@example.com", "sender@client.example", v); err != nil {
		t.Fatalf("sendVacationEmail failed: %v", err)
	}

	gotArgsBytes, err := os.ReadFile(argsFile)
	if err != nil {
		t.Fatalf("ReadFile args: %v", err)
	}
	gotArgs := strings.Split(strings.TrimSuffix(string(gotArgsBytes), "\n"), "\n")
	wantArgs := []string{"-i", "-f", "", "--", "sender@client.example"}
	if strings.Join(gotArgs, "|") != strings.Join(wantArgs, "|") {
		t.Fatalf("sendmail args = %v, want %v", gotArgs, wantArgs)
	}

	// Reject sender starting with '-'
	if err := sendVacationEmail("alice@example.com", "-X/etc/passwd@client.example", v); err == nil {
		t.Fatal("expected error for sender starting with '-'")
	}
}

func TestIsVacationActiveAt(t *testing.T) {
	now := time.Date(2026, 7, 15, 10, 0, 0, 0, time.UTC)

	// Active with NULL start and NULL end
	if !isVacationActiveAt(&model.Mailbox{VacationIsOn: true}, now) {
		t.Fatal("expected vacation with NULL start/end dates to be active when VacationIsOn=true")
	}
	// Inactive when VacationIsOn=false
	if isVacationActiveAt(&model.Mailbox{VacationIsOn: false}, now) {
		t.Fatal("expected inactive when VacationIsOn=false")
	}
	// Future start date -> inactive
	if isVacationActiveAt(&model.Mailbox{
		VacationIsOn:      true,
		VacationStartDate: sql.NullTime{Time: now.Add(48 * time.Hour), Valid: true},
	}, now) {
		t.Fatal("expected inactive before start date")
	}
	// Past end date -> inactive
	if isVacationActiveAt(&model.Mailbox{
		VacationIsOn:    true,
		VacationEndDate: sql.NullTime{Time: now.Add(-48 * time.Hour), Valid: true},
	}, now) {
		t.Fatal("expected inactive after end date")
	}
}

func TestIsReplySafe(t *testing.T) {
	safe := mail.Header{
		"From": {"Alice <alice@client.example>"},
	}
	if !isReplySafe(safe) {
		t.Fatal("expected normal message to be reply-safe")
	}

	unsafeCases := []mail.Header{
		{"From": {"alice@client.example"}, "Precedence": {"bulk"}},
		{"From": {"alice@client.example"}, "Auto-Submitted": {"auto-replied"}},
		{"From": {"alice@client.example"}, "List-Id": {"<dev.example.com>"}},
		{"From": {"alice@client.example"}, "Return-Path": {"<>"}},
		{"From": {"MAILER-DAEMON@example.com"}},
		{"From": {"alice@client.example"}, "X-Loop": {"bob@example.com"}},
		{"From": {"alice@client.example"}, "X-Spam-Flag": {"YES"}},
		{"From": {"noreply@service.example"}},
		{"From": {"alice@client.example"}, "X-Auto-Response-Suppress": {"All"}},
		{"From": {"alice@client.example"}, "X-Autoreply": {"yes"}},
		{"From": {"alice@client.example"}, "List-Owner": {"<mailto:owner@example.com>"}},
	}
	for i, hdr := range unsafeCases {
		if isReplySafe(hdr) {
			t.Errorf("case %d (%v): expected isReplySafe=false", i, hdr)
		}
	}
}

func TestVacationStoreHelpers_SettingsNotifiedAndRecord(t *testing.T) {
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatalf("sqlmock.New: %v", err)
	}
	defer db.Close()
	st := store.New(db)

	// 1. getVacationSettings
	start := time.Now().Add(-2 * time.Hour)
	end := time.Now().Add(24 * time.Hour)
	mock.ExpectQuery("SELECT\\s+m\\.id,\\s+m\\.vacation_is_on,\\s+m\\.vacation_subject,\\s+m\\.vacation_body,\\s+m\\.vacation_start_date,\\s+m\\.vacation_end_date").
		WithArgs("alice", "example.com").
		WillReturnRows(sqlmock.NewRows([]string{
			"id", "vacation_is_on", "vacation_subject", "vacation_body", "vacation_start_date", "vacation_end_date",
		}).AddRow(15, true, "Away", "Back soon", start, end))

	v, err := getVacationSettings(t.Context(), st, "alice@example.com")
	if err != nil {
		t.Fatalf("getVacationSettings failed: %v", err)
	}
	if !v.VacationIsOn || v.VacationSubject != "Away" || !isVacationActive(v) {
		t.Fatalf("unexpected vacation settings: %+v", v)
	}

	if _, err := getVacationSettings(t.Context(), st, "invalid-email"); err == nil {
		t.Fatal("expected error for invalid email in getVacationSettings")
	}

	// 2. hasBeenNotified: not found -> false; 2h ago -> true; 30h ago -> false
	mock.ExpectQuery(regexp.QuoteMeta("SELECT notified_at FROM vacation_notify WHERE on_vacation = ? AND notified = ?")).
		WithArgs("alice@example.com", "sender@client.example").
		WillReturnError(sql.ErrNoRows)
	notified, err := hasBeenNotified(t.Context(), st, "alice@example.com", "sender@client.example")
	if err != nil || notified {
		t.Fatalf("expected notified=false on ErrNoRows, got %v (err=%v)", notified, err)
	}

	mock.ExpectQuery(regexp.QuoteMeta("SELECT notified_at FROM vacation_notify WHERE on_vacation = ? AND notified = ?")).
		WithArgs("alice@example.com", "sender@client.example").
		WillReturnRows(sqlmock.NewRows([]string{"notified_at"}).AddRow(time.Now().Add(-2 * time.Hour)))
	notified, err = hasBeenNotified(t.Context(), st, "alice@example.com", "sender@client.example")
	if err != nil || !notified {
		t.Fatalf("expected notified=true within 24h, got %v (err=%v)", notified, err)
	}

	mock.ExpectQuery(regexp.QuoteMeta("SELECT notified_at FROM vacation_notify WHERE on_vacation = ? AND notified = ?")).
		WithArgs("alice@example.com", "sender@client.example").
		WillReturnRows(sqlmock.NewRows([]string{"notified_at"}).AddRow(time.Now().Add(-30 * time.Hour)))
	notified, err = hasBeenNotified(t.Context(), st, "alice@example.com", "sender@client.example")
	if err != nil || notified {
		t.Fatalf("expected notified=false after 30h, got %v (err=%v)", notified, err)
	}

	// 3. recordNotification + getSender
	mock.ExpectExec(regexp.QuoteMeta("INSERT INTO vacation_notify (on_vacation, notified, notified_at)")).
		WithArgs("alice@example.com", "sender@client.example", sqlmock.AnyArg()).
		WillReturnResult(sqlmock.NewResult(1, 1))
	if err := recordNotification(t.Context(), st, "alice@example.com", "sender@client.example"); err != nil {
		t.Fatalf("recordNotification failed: %v", err)
	}

	sender, err := getSender(mail.Header{"From": {"\"Sender Name\" <sender@client.example>"}})
	if err != nil || sender != "sender@client.example" {
		t.Fatalf("getSender = %q, err=%v", sender, err)
	}
	if _, err := getSender(mail.Header{"From": {"-bad@client.example"}}); err == nil {
		t.Fatal("expected getSender to reject leading '-' address")
	}

	// Verify resolveReplyTarget prefers envelope sender over spoofed From: header
	spoofedHdr := mail.Header{
		"From":        {"victim@target.example"},
		"Return-Path": {"<bounce-sender@real.example>"},
	}
	if target, err := resolveReplyTarget("real@sender.example", spoofedHdr); err != nil || target != "real@sender.example" {
		t.Fatalf("resolveReplyTarget(envSender) = %q, err=%v; want real@sender.example", target, err)
	}
	if target, err := resolveReplyTarget("", spoofedHdr); err != nil || target != "bounce-sender@real.example" {
		t.Fatalf("resolveReplyTarget(Return-Path fallback) = %q, err=%v; want bounce-sender@real.example", target, err)
	}
	if _, err := resolveReplyTarget("", mail.Header{"From": {"victim@target.example"}}); err == nil {
		t.Fatal("expected resolveReplyTarget to refuse replying when neither envSender nor Return-Path is present")
	}

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet SQL expectations: %v", err)
	}
}
