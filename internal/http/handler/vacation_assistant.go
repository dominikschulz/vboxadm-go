package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/dominikschulz/vboxadm-go/internal/config"
	"github.com/dominikschulz/vboxadm-go/internal/i18n"
	"github.com/dominikschulz/vboxadm-go/internal/iputil"
	"github.com/dominikschulz/vboxadm-go/internal/ratelimit"
	"github.com/dominikschulz/vboxadm-go/internal/session"
)

// VacationAssistantHandler serves the optional config-gated out-of-office drafting endpoint.
type VacationAssistantHandler struct {
	cfg        *config.Config
	httpClient *http.Client
	limiter    *ratelimit.Tracker
}

// NewVacationAssistantHandler creates a new VacationAssistantHandler.
func NewVacationAssistantHandler(cfg *config.Config) *VacationAssistantHandler {
	timeout := 10 * time.Second
	if cfg != nil && cfg.AI.TimeoutSeconds > 0 {
		timeout = time.Duration(cfg.AI.TimeoutSeconds) * time.Second
	}
	return &VacationAssistantHandler{
		cfg:        cfg,
		httpClient: &http.Client{Timeout: timeout},
		limiter: ratelimit.New(ratelimit.Options{
			MaxIPEntries:      2000,
			MaxAccountEntries: 2000,
			IPRateEvery:       6 * time.Second,
			IPBurst:           10,
			AccountRateEvery:  6 * time.Second,
			AccountBurst:      5,
		}),
	}
}

type vacationDraftRequest struct {
	Language  string `json:"language"`
	Tone      string `json:"tone"`
	StartDate string `json:"start_date"`
	EndDate   string `json:"end_date"`
	Name      string `json:"name"`
	Contact   string `json:"contact"`
}

type vacationDraftResponse struct {
	OK      bool   `json:"ok"`
	Subject string `json:"subject"`
	Body    string `json:"body"`
}

// Draft handles POST /api/vacation/draft when cfg.AI.Enabled is true.
func (h *VacationAssistantHandler) Draft(w http.ResponseWriter, r *http.Request) {
	if h.cfg == nil || !h.cfg.AI.Enabled {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	userSession, ok := session.GetUserFromContext(r.Context())
	if !ok {
		writeJSONError(w, http.StatusUnauthorized, "Unauthorized")
		return
	}
	if h.limiter != nil {
		if dec := h.limiter.Check(iputil.GetClientIP(r), userSession.Email, "vacation_ai"); !dec.Allowed {
			writeJSONError(w, http.StatusTooManyRequests, "Too many requests; please try again shortly.")
			return
		}
	}

	var req vacationDraftRequest
	dec := json.NewDecoder(io.LimitReader(r.Body, 8192))
	if err := dec.Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "Invalid JSON request body.")
		return
	}

	lang := i18n.NormalizeLocale(req.Language)
	if lang == "" {
		lang = i18n.ResolveLocale(r, h.cfg.DefaultLocale())
	}

	tone := strings.ToLower(strings.TrimSpace(req.Tone))
	switch tone {
	case "formal", "friendly", "concise":
	default:
		tone = "formal"
	}

	startStr := strings.TrimSpace(req.StartDate)
	endStr := strings.TrimSpace(req.EndDate)
	var startTime, endTime time.Time
	var hasStart, hasEnd bool
	if startStr != "" {
		parsed, err := time.Parse("2006-01-02", startStr)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, i18n.T(lang, "mailboxes.err_vacation_date_format"))
			return
		}
		startTime = parsed
		hasStart = true
	}
	if endStr != "" {
		parsed, err := time.Parse("2006-01-02", endStr)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, i18n.T(lang, "mailboxes.err_vacation_date_format"))
			return
		}
		endTime = parsed
		hasEnd = true
	}
	if hasStart && hasEnd && endTime.Before(startTime) {
		writeJSONError(w, http.StatusBadRequest, i18n.T(lang, "mailboxes.err_vacation_date_order"))
		return
	}

	name := strings.TrimSpace(req.Name)
	if len(name) > 120 {
		name = name[:120]
	}
	contact := strings.TrimSpace(req.Contact)
	if len(contact) > 160 {
		contact = contact[:160]
	}

	provider := strings.ToLower(strings.TrimSpace(h.cfg.AI.Provider))
	if provider == "openai" {
		subj, body, err := h.generateViaOpenAI(r.Context(), lang, tone, startStr, endStr, name, contact)
		if err != nil {
			writeJSONError(w, http.StatusBadGateway, i18n.T(lang, "vacation_ai.error_default"))
			return
		}
		writeJSONResponse(w, http.StatusOK, vacationDraftResponse{
			OK:      true,
			Subject: subj,
			Body:    body,
		})
		return
	}

	subj, body := buildBuiltinVacationDraft(lang, tone, hasStart, startTime, hasEnd, endTime, name, contact)
	writeJSONResponse(w, http.StatusOK, vacationDraftResponse{
		OK:      true,
		Subject: subj,
		Body:    body,
	})
}

func formatDraftDate(lang string, t time.Time) string {
	if lang == "de" {
		return t.Format("02.01.2006")
	}
	return t.Format("2006-01-02")
}

func buildBuiltinVacationDraft(lang, tone string, hasStart bool, startTime time.Time, hasEnd bool, endTime time.Time, name, contact string) (string, string) {
	if lang == "de" {
		return buildGermanDraft(tone, hasStart, startTime, hasEnd, endTime, name, contact)
	}
	return buildEnglishDraft(tone, hasStart, startTime, hasEnd, endTime, name, contact)
}

func buildEnglishDraft(tone string, hasStart bool, startTime time.Time, hasEnd bool, endTime time.Time, name, contact string) (string, string) {
	subject := "Out of Office"
	datePhrase := "at the moment"
	switch {
	case hasStart && hasEnd:
		s := formatDraftDate("en", startTime)
		e := formatDraftDate("en", endTime)
		subject = fmt.Sprintf("Out of Office (%s to %s)", s, e)
		datePhrase = fmt.Sprintf("from %s through %s", s, e)
	case hasEnd:
		e := formatDraftDate("en", endTime)
		subject = fmt.Sprintf("Out of Office (until %s)", e)
		datePhrase = "until " + e
	case hasStart:
		s := formatDraftDate("en", startTime)
		subject = fmt.Sprintf("Out of Office (starting %s)", s)
		datePhrase = "starting " + s
	}

	signOff := "Best regards"
	if name != "" {
		signOff = "Best regards,\n" + name
	}

	switch tone {
	case "friendly":
		body := fmt.Sprintf("Hi there,\n\nThanks for reaching out! I am away from the office %s and have limited access to email. I will get back to you as soon as I return.", datePhrase)
		if contact != "" {
			body += fmt.Sprintf("\n\nIf it's urgent, please reach out to %s in the meantime.", contact)
		}
		if name != "" {
			body += "\n\nWarm regards,\n" + name
		} else {
			body += "\n\nWarm regards"
		}
		return subject, body

	case "concise":
		body := fmt.Sprintf("I am out of the office %s and will reply upon my return.", datePhrase)
		if contact != "" {
			body += fmt.Sprintf(" For urgent matters, please contact %s.", contact)
		}
		if name != "" {
			body += "\n\n— " + name
		}
		return subject, body

	default: // formal
		body := fmt.Sprintf("Hello,\n\nThank you for your message. I am out of the office %s with no regular access to email. I will review and respond to your message promptly after my return.", datePhrase)
		if contact != "" {
			body += fmt.Sprintf("\n\nFor urgent matters during my absence, please contact %s.", contact)
		}
		body += "\n\n" + signOff
		return subject, body
	}
}

func buildGermanDraft(tone string, hasStart bool, startTime time.Time, hasEnd bool, endTime time.Time, name, contact string) (string, string) {
	subject := "Abwesenheitsnotiz"
	datePhrase := "derzeit"
	switch {
	case hasStart && hasEnd:
		s := formatDraftDate("de", startTime)
		e := formatDraftDate("de", endTime)
		subject = fmt.Sprintf("Abwesenheitsnotiz (%s bis %s)", s, e)
		datePhrase = fmt.Sprintf("vom %s bis einschließlich %s", s, e)
	case hasEnd:
		e := formatDraftDate("de", endTime)
		subject = fmt.Sprintf("Abwesenheitsnotiz (bis %s)", e)
		datePhrase = "bis einschließlich " + e
	case hasStart:
		s := formatDraftDate("de", startTime)
		subject = fmt.Sprintf("Abwesenheitsnotiz (ab %s)", s)
		datePhrase = "ab dem " + s
	}

	switch tone {
	case "friendly":
		body := fmt.Sprintf("Hallo,\n\nvielen Dank für Ihre Nachricht! Ich bin %s nicht im Büro und lese meine E-Mails nur eingeschränkt. Nach meiner Rückkehr melde ich mich gerne zurück.", datePhrase)
		if contact != "" {
			body += fmt.Sprintf("\n\nIn dringenden Fällen wenden Sie sich bitte zwischenzeitlich an %s.", contact)
		}
		if name != "" {
			body += "\n\nViele Grüße\n" + name
		} else {
			body += "\n\nViele Grüße"
		}
		return subject, body

	case "concise":
		body := fmt.Sprintf("Ich bin %s abwesend und beantworte Ihre E-Mail nach meiner Rückkehr.", datePhrase)
		if contact != "" {
			body += fmt.Sprintf(" Bei dringenden Anliegen wenden Sie sich bitte an %s.", contact)
		}
		if name != "" {
			body += "\n\n— " + name
		}
		return subject, body

	default: // formal
		body := fmt.Sprintf("Guten Tag,\n\nvielen Dank für Ihre E-Mail. Ich befinde mich %s außer Haus und habe keinen regelmäßigen Zugriff auf mein Postfach. Ich werde Ihre Nachricht nach meiner Rückkehr schnellstmöglich bearbeiten.", datePhrase)
		if contact != "" {
			body += fmt.Sprintf("\n\nIn dringenden Angelegenheiten wenden Sie sich bitte an %s.", contact)
		}
		if name != "" {
			body += "\n\nMit freundlichen Grüßen\n" + name
		} else {
			body += "\n\nMit freundlichen Grüßen"
		}
		return subject, body
	}
}

func (h *VacationAssistantHandler) generateViaOpenAI(ctx context.Context, lang, tone, startDate, endDate, name, contact string) (string, string, error) {
	baseURL := strings.TrimRight(strings.TrimSpace(h.cfg.AI.BaseURL), "/")
	endpoint := baseURL
	if !strings.HasSuffix(endpoint, "/chat/completions") {
		endpoint += "/chat/completions"
	}
	modelName := strings.TrimSpace(h.cfg.AI.Model)
	if modelName == "" {
		modelName = "gpt-4o-mini"
	}

	langLabel := "English"
	if lang == "de" {
		langLabel = "German"
	}
	userPrompt := fmt.Sprintf(
		"Draft an out-of-office email auto-responder in %s with a %s tone. Start date: %q, End date: %q, Sender name: %q, Backup contact: %q. Return strict JSON with keys \"subject\" and \"body\" only.",
		langLabel, tone, startDate, endDate, name, contact,
	)

	payload := map[string]any{
		"model": modelName,
		"messages": []map[string]string{
			{"role": "system", "content": "You write polite, clear email out-of-office auto-replies and respond ONLY with a JSON object containing \"subject\" and \"body\" string fields."},
			{"role": "user", "content": userPrompt},
		},
		"temperature": 0.4,
	}
	rawBody, err := json.Marshal(payload)
	if err != nil {
		return "", "", err
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(rawBody))
	if err != nil {
		return "", "", err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	if apiKey := strings.TrimSpace(h.cfg.AI.APIKey); apiKey != "" {
		httpReq.Header.Set("Authorization", "Bearer "+apiKey)
	}

	resp, err := h.httpClient.Do(httpReq)
	if err != nil {
		return "", "", err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", "", fmt.Errorf("AI upstream returned status %d", resp.StatusCode)
	}

	var completion struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 65536)).Decode(&completion); err != nil {
		return "", "", err
	}
	if len(completion.Choices) == 0 {
		return "", "", errors.New("empty AI choices")
	}

	content := strings.TrimSpace(completion.Choices[0].Message.Content)
	content = strings.TrimPrefix(content, "```json")
	content = strings.TrimPrefix(content, "```")
	content = strings.TrimSuffix(content, "```")
	content = strings.TrimSpace(content)

	var parsed struct {
		Subject string `json:"subject"`
		Body    string `json:"body"`
	}
	if err := json.Unmarshal([]byte(content), &parsed); err != nil || strings.TrimSpace(parsed.Body) == "" {
		return "", "", errors.New("invalid AI JSON content")
	}
	if strings.TrimSpace(parsed.Subject) == "" {
		parsed.Subject = i18n.T(lang, "mailboxes.vacation_subject_placeholder")
	}
	return strings.TrimSpace(parsed.Subject), strings.TrimSpace(parsed.Body), nil
}
