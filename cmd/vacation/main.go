package main

import (
	"context"
	"database/sql"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"mime"
	"net/mail"
	"os"
	"os/exec"
	"strings"
	"time"

	_ "github.com/go-sql-driver/mysql"
	"github.com/dominikschulz/vboxadm-go/internal/config"
	"github.com/dominikschulz/vboxadm-go/internal/database"
	"github.com/dominikschulz/vboxadm-go/internal/model"
	"github.com/dominikschulz/vboxadm-go/internal/store"
)

var sendmailBin = "/usr/sbin/sendmail"

var headerSanitizer = strings.NewReplacer("\r", "", "\n", "", "\x00", "")

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	configPath := flag.String("config", "", "Path to configuration file")
	flag.Parse()

	args := flag.Args()
	if len(args) < 1 || len(args) > 2 {
		log.Println("Usage: vboxadm-vacation [--config <path>] <recipient> [sender]")
		os.Exit(1)
	}
	recipientArg := args[0]

	// When Postfix passes the envelope sender (${sender}), never reply to bounces/null senders.
	envSender := ""
	if len(args) == 2 {
		envSender = strings.TrimSpace(args[1])
		if envSender == "" || envSender == "<>" || isDaemonAddress(envSender) {
			log.Println("Envelope sender is null or daemon address. Exiting.")
			return nil
		}
	}

	// Parse the argument to get the actual recipient email
	localPart, domain, err := parseRecipient(recipientArg)
	if err != nil {
		return fmt.Errorf("parsing recipient address '%s': %w", recipientArg, err)
	}
	recipientEmail := localPart + "@" + domain

	// Read the email headers from standard input with a 512 KiB cap to prevent memory exhaustion
	msg, err := mail.ReadMessage(io.LimitReader(os.Stdin, 512*1024))
	if err != nil {
		return fmt.Errorf("reading email from stdin: %w", err)
	}

	// Perform checks on email headers to prevent loops and replying to spam/lists
	if !isReplySafe(msg.Header) {
		log.Println("Email is not safe to reply to (potential loop, spam, or mailing list). Exiting.")
		return nil
	}

	// Per RFC 3834 §4, reply strictly to the validated envelope sender (or Return-Path if CLI arg omitted).
	senderEmail, err := resolveReplyTarget(envSender, msg.Header)
	if err != nil {
		log.Printf("Could not determine safe reply target: %v. Exiting.", err)
		return nil
	}

	if strings.EqualFold(senderEmail, recipientEmail) {
		log.Println("Sender matches recipient; refusing to reply to self. Exiting.")
		return nil
	}

	// Load the configuration
	cfg, err := config.FindAndLoad(*configPath)
	if err != nil {
		return fmt.Errorf("loading configuration: %w", err)
	}

	// Initialize the database connection
	dbConn, err := database.InitDB(cfg)
	if err != nil {
		return fmt.Errorf("initializing database: %w", err)
	}
	defer dbConn.Close()

	st := store.New(dbConn)
	ctx := context.Background()

	// Get vacation settings for the recipient
	vacation, err := getVacationSettings(ctx, st, recipientEmail)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil // No vacation settings for this user, exit gracefully.
		}
		return fmt.Errorf("getting vacation settings: %w", err)
	}

	// Check if vacation is currently active
	if !isVacationActive(vacation) {
		return nil
	}

	// Check if a notification has already been sent recently
	notified, err := hasBeenNotified(ctx, st, recipientEmail, senderEmail)
	if err != nil {
		return fmt.Errorf("checking notification status: %w", err)
	}
	if notified {
		return nil
	}

	// Send the vacation email
	if err := sendVacationEmail(recipientEmail, senderEmail, vacation); err != nil {
		return fmt.Errorf("sending vacation email: %w", err)
	}

	// Record the notification
	if err := recordNotification(ctx, st, recipientEmail, senderEmail); err != nil {
		return fmt.Errorf("recording notification: %w", err)
	}

	log.Printf("Vacation reply sent from %s to %s", recipientEmail, senderEmail)
	return nil
}

func sanitizeHeaderValue(s string) string {
	return strings.TrimSpace(headerSanitizer.Replace(s))
}

func isDaemonAddress(addr string) bool {
	lower := strings.ToLower(addr)
	return strings.Contains(lower, "mailer-daemon") ||
		strings.Contains(lower, "postmaster@") ||
		strings.Contains(lower, "listserv") ||
		strings.Contains(lower, "majordomo") ||
		strings.Contains(lower, "noreply") ||
		strings.Contains(lower, "no-reply")
}

func validateCleanEmail(addr string) (string, error) {
	if strings.ContainsAny(addr, "\r\n\x00 \t") {
		return "", errors.New("address contains control or whitespace characters")
	}
	if strings.HasPrefix(addr, "-") {
		return "", errors.New("address cannot start with '-'")
	}
	parsed, err := mail.ParseAddress(addr)
	if err != nil || parsed.Address != addr {
		return "", fmt.Errorf("invalid email address %q", addr)
	}
	return parsed.Address, nil
}

// parseRecipient unrolls the special recipient format `local_part#domain@autoreply.host`
// into its constituent local_part and domain.
func parseRecipient(address string) (localPart, domain string, err error) {
	if strings.ContainsAny(address, "\r\n\x00 \t") {
		return "", "", errors.New("invalid recipient format: contains control or whitespace characters")
	}
	if !strings.Contains(address, "@") {
		return "", "", errors.New("invalid recipient format: no @ symbol")
	}
	parts := strings.Split(address, "@")
	if len(parts) != 2 {
		return "", "", errors.New("invalid recipient format: multiple @ symbols")
	}
	userAndDomain := parts[0]

	if !strings.Contains(userAndDomain, "#") {
		return "", "", errors.New("invalid recipient format: no # symbol in user part")
	}
	userParts := strings.Split(userAndDomain, "#")
	if len(userParts) != 2 || userParts[0] == "" || userParts[1] == "" {
		return "", "", fmt.Errorf("invalid user#domain format: %s", userAndDomain)
	}
	localPart = userParts[0]
	domain = userParts[1]
	if _, err := validateCleanEmail(localPart + "@" + domain); err != nil {
		return "", "", err
	}
	return localPart, domain, nil
}

// isReplySafe checks email headers for common signs of spam, mailing lists,
// or other automated messages to prevent mail loops.
func isReplySafe(header mail.Header) bool {
	if p := header.Get("Precedence"); p != "" {
		p = strings.ToLower(strings.TrimSpace(p))
		if p == "bulk" || p == "list" || p == "junk" {
			return false
		}
	}

	if strings.EqualFold(strings.TrimSpace(header.Get("X-Spam-Flag")), "yes") {
		return false
	}

	if autoSubmitted := strings.TrimSpace(header.Get("Auto-Submitted")); autoSubmitted != "" && !strings.EqualFold(autoSubmitted, "no") {
		return false
	}

	listHeaders := []string{
		"List-Id",
		"List-Post",
		"List-Subscribe",
		"List-Help",
		"List-Unsubscribe",
		"List-Owner",
		"Mailing-List",
		"X-Auto-Response-Suppress",
		"X-Autoreply",
		"X-Autorespond",
	}
	for _, h := range listHeaders {
		if header.Get(h) != "" {
			return false
		}
	}

	if header.Get("X-Loop") != "" {
		return false
	}

	if strings.TrimSpace(header.Get("Return-Path")) == "<>" {
		return false
	}

	fromHeader := header.Get("From")
	return !isDaemonAddress(fromHeader)
}

// resolveReplyTarget determines the RFC 3834 auto-reply destination from the SMTP envelope
// sender (preferred) or the Return-Path header, avoiding backscatter to spoofable From: headers.
func resolveReplyTarget(envSender string, header mail.Header) (string, error) {
	candidate := strings.TrimSpace(envSender)
	if candidate == "" {
		candidate = strings.TrimSpace(header.Get("Return-Path"))
	}
	if candidate == "" || candidate == "<>" {
		return "", errors.New("no valid envelope sender or Return-Path")
	}
	parsed, err := mail.ParseAddress(candidate)
	if err != nil {
		return "", fmt.Errorf("could not parse reply target %q: %w", candidate, err)
	}
	if isDaemonAddress(parsed.Address) {
		return "", fmt.Errorf("refusing to reply to daemon address %q", parsed.Address)
	}
	return validateCleanEmail(parsed.Address)
}

// getSender parses the 'From' header to get the sender's email address.
func getSender(header mail.Header) (string, error) {
	from, err := mail.ParseAddress(header.Get("From"))
	if err != nil {
		return "", fmt.Errorf("could not parse 'From' header: %w", err)
	}
	return validateCleanEmail(from.Address)
}

func getVacationSettings(ctx context.Context, st store.VacationStore, email string) (*model.Mailbox, error) {
	p := strings.Split(email, "@")
	if len(p) != 2 {
		return nil, fmt.Errorf("invalid email address: %s", email)
	}
	return st.GetVacationSettings(ctx, p[0], p[1])
}

func isVacationActive(v *model.Mailbox) bool {
	return isVacationActiveAt(v, time.Now())
}

func isVacationActiveAt(v *model.Mailbox, now time.Time) bool {
	if !v.VacationIsOn {
		return false
	}
	if v.VacationStartDate.Valid && now.Before(v.VacationStartDate.Time) {
		return false
	}
	if v.VacationEndDate.Valid && now.After(v.VacationEndDate.Time.Add(24*time.Hour)) {
		return false
	}
	return true
}

func hasBeenNotified(ctx context.Context, st store.VacationStore, recipient, sender string) (bool, error) {
	notifiedAt, found, err := st.GetLastVacationNotification(ctx, recipient, sender)
	if err != nil || !found {
		return false, err
	}
	return time.Since(notifiedAt) < 24*time.Hour, nil
}

func buildVacationMessage(recipient, sender string, v *model.Mailbox) (string, error) {
	cleanRecipient, err := validateCleanEmail(sanitizeHeaderValue(recipient))
	if err != nil {
		return "", fmt.Errorf("invalid vacation sender address: %w", err)
	}
	cleanSender, err := validateCleanEmail(sanitizeHeaderValue(sender))
	if err != nil {
		return "", fmt.Errorf("invalid vacation recipient address: %w", err)
	}

	cleanSubject := sanitizeHeaderValue(v.VacationSubject)
	if cleanSubject == "" {
		cleanSubject = "Out of Office"
	}
	encodedSubject := mime.QEncoding.Encode("utf-8", cleanSubject)

	body := strings.ReplaceAll(v.VacationBody, "\r\n", "\n")

	msg := fmt.Sprintf(
		"From: %s\n"+
			"To: %s\n"+
			"Subject: %s\n"+
			"Date: %s\n"+
			"MIME-Version: 1.0\n"+
			"Content-Type: text/plain; charset=UTF-8\n"+
			"Content-Transfer-Encoding: 8bit\n"+
			"Auto-Submitted: auto-replied\n"+
			"Precedence: bulk\n"+
			"X-Loop: %s\n"+
			"\n"+
			"%s\n",
		cleanRecipient,
		cleanSender,
		encodedSubject,
		time.Now().Format(time.RFC1123Z),
		cleanRecipient,
		body,
	)
	return msg, nil
}

func sendVacationEmail(recipient, sender string, v *model.Mailbox) error {
	cleanSender, err := validateCleanEmail(sanitizeHeaderValue(sender))
	if err != nil {
		return err
	}
	msg, err := buildVacationMessage(recipient, cleanSender, v)
	if err != nil {
		return err
	}

	cmd := exec.CommandContext(context.Background(), sendmailBin, "-i", "-f", "", "--", cleanSender)
	cmd.Stdin = strings.NewReader(msg)
	return cmd.Run()
}

func recordNotification(ctx context.Context, st store.VacationStore, recipient, sender string) error {
	return st.RecordVacationNotification(ctx, recipient, sender, time.Now().UTC())
}
