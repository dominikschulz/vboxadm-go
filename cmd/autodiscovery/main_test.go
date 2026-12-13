package main

import (
	"encoding/xml"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/dominikschulz/vboxadm-go/internal/config"
)

func setupAutodiscoveryTestConfig() {
	globalConfig = &config.Config{
		Autodiscovery: config.AutodiscoveryConfig{
			CompanyName: "ACME & Co <Mail>",
			IMAP: config.ServerConfig{
				Hostname:   "imap.example.com",
				Port:       993,
				SocketType: "SSL/TLS",
			},
			SMTP: config.ServerConfig{
				Hostname:   "smtp.example.com",
				Port:       587,
				SocketType: "STARTTLS",
			},
			POP3: config.ServerConfig{
				Hostname:   "pop.example.com",
				Port:       995,
				SocketType: "SSL/TLS",
			},
		},
	}
}

func TestHandleMicrosoftAutodiscover_PostBodyAndXMLEscaping(t *testing.T) {
	setupAutodiscoveryTestConfig()
	mux := newAutodiscoveryMux()

	// 1. Standard Outlook POST request with <EMailAddress> in XML body
	postBody := `<?xml version="1.0" encoding="utf-8"?>
<Autodiscover xmlns="http://schemas.microsoft.com/exchange/autodiscover/outlook/requestschema/2006">
  <Request>
    <EMailAddress>user@example.com</EMailAddress>
    <AcceptableResponseSchema>http://schemas.microsoft.com/exchange/autodiscover/outlook/responseschema/2006a</AcceptableResponseSchema>
  </Request>
</Autodiscover>`

	req := httptest.NewRequest(http.MethodPost, "/Autodiscover/Autodiscover.xml", strings.NewReader(postBody))
	req.Header.Set("Content-Type", "text/xml; charset=utf-8")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK for Outlook POST, got %d: %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if !strings.Contains(body, "<LoginName>user@example.com</LoginName>") {
		t.Fatalf("expected <LoginName>user@example.com</LoginName> in response:\n%s", body)
	}

	// Validate well-formed XML
	var parsed any
	if err := xml.Unmarshal(rec.Body.Bytes(), &parsed); err != nil {
		t.Fatalf("response is not valid XML: %v\n%s", err, body)
	}

	// 2. Attempted XML injection via config/email values is safely escaped or rejected
	globalConfig.Autodiscovery.SMTP.SocketType = "STARTTLS</Encryption><Injected>evil"
	req2 := httptest.NewRequest(http.MethodGet, "/autodiscover/autodiscover.xml/user@example.com", nil)
	rec2 := httptest.NewRecorder()
	mux.ServeHTTP(rec2, req2)

	if rec2.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d", rec2.Code)
	}
	if strings.Contains(rec2.Body.String(), "<Injected>evil") {
		t.Fatalf("XML injection was NOT escaped:\n%s", rec2.Body.String())
	}
}

func TestHandleMozillaAutoconfig(t *testing.T) {
	setupAutodiscoveryTestConfig()
	mux := newAutodiscoveryMux()

	req := httptest.NewRequest(http.MethodGet, "/mail/config-v1.1.xml?emailaddress=alice@example.com", nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "ACME &amp; Co &lt;Mail&gt;") {
		t.Fatalf("expected escaped CompanyName in Mozilla XML:\n%s", rec.Body.String())
	}
}

func TestAutodiscovery_OmitPOP3AndInvalidRequests(t *testing.T) {
	setupAutodiscoveryTestConfig()
	globalConfig.Autodiscovery.POP3.Hostname = ""
	mux := newAutodiscoveryMux()

	// Mozilla omits pop3 incomingServer when POP3.Hostname is empty
	reqMoz := httptest.NewRequest(http.MethodGet, "/mail/config-v1.1.xml?emailaddress=alice@example.com", nil)
	recMoz := httptest.NewRecorder()
	mux.ServeHTTP(recMoz, reqMoz)
	if recMoz.Code != http.StatusOK {
		t.Fatalf("Mozilla expected 200, got %d", recMoz.Code)
	}
	if strings.Contains(strings.ToLower(recMoz.Body.String()), "pop3") {
		t.Fatalf("expected POP3 omitted from Mozilla XML when hostname empty:\n%s", recMoz.Body.String())
	}

	// Microsoft omits POP3 Protocol block when POP3.Hostname is empty
	reqMS := httptest.NewRequest(http.MethodGet, "/autodiscover/autodiscover.xml?Email=alice@example.com", nil)
	recMS := httptest.NewRecorder()
	mux.ServeHTTP(recMS, reqMS)
	if recMS.Code != http.StatusOK {
		t.Fatalf("Microsoft expected 200, got %d", recMS.Code)
	}
	if strings.Contains(recMS.Body.String(), "<Type>POP3</Type>") {
		t.Fatalf("expected POP3 omitted from Microsoft XML when hostname empty:\n%s", recMS.Body.String())
	}

	// Invalid / missing email addresses return 400 Bad Request
	badURLs := []string{
		"/mail/config-v1.1.xml",
		"/mail/config-v1.1.xml?emailaddress=not-an-email",
		"/autodiscover/autodiscover.xml",
		"/autodiscover/autodiscover.xml?email=bad@addr@extra",
	}
	for _, u := range badURLs {
		req := httptest.NewRequest(http.MethodGet, u, nil)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("GET %s expected 400 Bad Request, got %d", u, rec.Code)
		}
	}
}
