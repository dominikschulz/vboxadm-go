// Autodiscovery server for email clients (Thunderbird, Outlook, etc.)
// Provides configuration files based on the requested email address.
// Listens on port 8081 by default.
// Note: Prefer https://datatracker.ietf.org/doc/html/rfc6186 (DNS based discovery).
package main

import (
	"encoding/xml"
	"flag"
	"io"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/dominikschulz/vboxadm-go/internal/config"
	"github.com/dominikschulz/vboxadm-go/internal/http/middleware"
	"github.com/dominikschulz/vboxadm-go/internal/model"
)

var globalConfig *config.Config

const maxAutodiscoverBodyBytes = 64 * 1024

func newAutodiscoveryMux() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/mail/config-v1.1.xml", handleMozillaAutoconfig)
	mux.HandleFunc("/autodiscover/autodiscover.xml", handleMicrosoftAutodiscover)
	mux.HandleFunc("/autodiscover/autodiscover.xml/", handleMicrosoftAutodiscover)
	mux.HandleFunc("/Autodiscover/Autodiscover.xml", handleMicrosoftAutodiscover)
	mux.HandleFunc("/Autodiscover/Autodiscover.xml/", handleMicrosoftAutodiscover)
	return mux
}

func main() {
	configPath := flag.String("config", "", "Path to configuration file")
	flag.Parse()

	var err error
	globalConfig, err = config.FindAndLoad(*configPath)
	if err != nil {
		log.Fatalf("Error loading configuration: %v", err)
	}

	mux := newAutodiscoveryMux()

	server := &http.Server{
		Addr:              globalConfig.Server.AutodiscoveryAddr,
		Handler:           middleware.SecurityHeaders(mux),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	log.Printf("Starting autodiscovery server on %s...", globalConfig.Server.AutodiscoveryAddr)
	if err := server.ListenAndServe(); err != nil {
		log.Fatalf("Error starting server: %v", err)
	}
}

func validateAutodiscoveryEmail(email string) (domain string, ok bool) {
	email = strings.TrimSpace(email)
	if email == "" || len(email) > 254 || strings.ContainsAny(email, "\r\n\x00 \t") {
		return "", false
	}
	parts := strings.Split(email, "@")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return "", false
	}
	if err := model.ValidateLocalPart(parts[0]); err != nil {
		return "", false
	}
	if err := model.ValidateDomainName(parts[1]); err != nil {
		return "", false
	}
	return parts[1], true
}

// handleMozillaAutoconfig serves the XML file for Thunderbird and other clients
// that follow the Mozilla autoconfiguration standard.
func handleMozillaAutoconfig(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	email := strings.TrimSpace(r.URL.Query().Get("emailaddress"))
	if email == "" {
		http.Error(w, "Missing emailaddress query parameter", http.StatusBadRequest)
		return
	}

	domain, ok := validateAutodiscoveryEmail(email)
	if !ok {
		http.Error(w, "Invalid email address", http.StatusBadRequest)
		return
	}

	type mozillaServer struct {
		Type           string `xml:"type,attr"`
		Hostname       string `xml:"hostname"`
		Port           int    `xml:"port"`
		SocketType     string `xml:"socketType"`
		Username       string `xml:"username"`
		Authentication string `xml:"authentication"`
	}
	type mozillaEmailProvider struct {
		ID             string          `xml:"id,attr"`
		Domain         string          `xml:"domain"`
		DisplayName    string          `xml:"displayName"`
		IncomingServer []mozillaServer `xml:"incomingServer"`
		OutgoingServer mozillaServer   `xml:"outgoingServer"`
	}
	type mozillaClientConfig struct {
		XMLName       xml.Name             `xml:"clientConfig"`
		Version       string               `xml:"version,attr"`
		EmailProvider mozillaEmailProvider `xml:"emailProvider"`
	}

	incoming := []mozillaServer{
		{
			Type:           "imap",
			Hostname:       globalConfig.Autodiscovery.IMAP.Hostname,
			Port:           globalConfig.Autodiscovery.IMAP.Port,
			SocketType:     globalConfig.Autodiscovery.IMAP.SocketType,
			Username:       email,
			Authentication: "password-cleartext",
		},
	}
	if globalConfig.Autodiscovery.POP3.Hostname != "" {
		incoming = append(incoming, mozillaServer{
			Type:           "pop3",
			Hostname:       globalConfig.Autodiscovery.POP3.Hostname,
			Port:           globalConfig.Autodiscovery.POP3.Port,
			SocketType:     globalConfig.Autodiscovery.POP3.SocketType,
			Username:       email,
			Authentication: "password-cleartext",
		})
	}

	cfg := mozillaClientConfig{
		Version: "1.1",
		EmailProvider: mozillaEmailProvider{
			ID:             domain,
			Domain:         domain,
			DisplayName:    globalConfig.Autodiscovery.CompanyName,
			IncomingServer: incoming,
			OutgoingServer: mozillaServer{
				Type:           "smtp",
				Hostname:       globalConfig.Autodiscovery.SMTP.Hostname,
				Port:           globalConfig.Autodiscovery.SMTP.Port,
				SocketType:     globalConfig.Autodiscovery.SMTP.SocketType,
				Username:       email,
				Authentication: "password-cleartext",
			},
		},
	}

	out, err := xml.MarshalIndent(cfg, "", "  ")
	if err != nil {
		log.Printf("Error encoding Mozilla XML for %q: %v", email, err) //nolint:gosec // email is validated by validateAutodiscoveryEmail against control chars
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/xml; charset=utf-8")
	_, _ = w.Write([]byte(xml.Header))
	_, _ = w.Write(out)
}

type msAutodiscoverRequest struct {
	Request struct {
		EMailAddress string `xml:"EMailAddress"`
	} `xml:"Request"`
}

type msProtocol struct {
	Type           string `xml:"Type"`
	Server         string `xml:"Server"`
	Port           int    `xml:"Port"`
	LoginName      string `xml:"LoginName"`
	DomainRequired string `xml:"DomainRequired"`
	SPA            string `xml:"SPA"`
	SSL            string `xml:"SSL,omitempty"`
	Encryption     string `xml:"Encryption,omitempty"`
	AuthRequired   string `xml:"AuthRequired"`
	UsePOPAuth     string `xml:"UsePOPAuth,omitempty"`
	SMTPLast       string `xml:"SMTPLast,omitempty"`
}

type msAccount struct {
	AccountType string       `xml:"AccountType"`
	Action      string       `xml:"Action"`
	Protocols   []msProtocol `xml:"Protocol"`
}

type msResponse struct {
	XMLNS   string    `xml:"xmlns,attr"`
	Account msAccount `xml:"Account"`
}

type msAutodiscoverResponse struct {
	XMLName  xml.Name   `xml:"Autodiscover"`
	XMLNS    string     `xml:"xmlns,attr"`
	Response msResponse `xml:"Response"`
}

func extractMicrosoftEmail(w http.ResponseWriter, r *http.Request) string {
	if r.Method == http.MethodPost && r.Body != nil {
		limited := http.MaxBytesReader(w, r.Body, maxAutodiscoverBodyBytes)
		defer limited.Close()
		bodyBytes, err := io.ReadAll(limited)
		if err == nil && len(bodyBytes) > 0 {
			var reqXML msAutodiscoverRequest
			if err := xml.Unmarshal(bodyBytes, &reqXML); err == nil {
				if addr := strings.TrimSpace(reqXML.Request.EMailAddress); addr != "" {
					return addr
				}
			}
		}
	}

	for _, key := range []string{"emailaddress", "Email", "email"} {
		if q := strings.TrimSpace(r.URL.Query().Get(key)); q != "" {
			return q
		}
	}

	trimmedPath := strings.TrimSuffix(r.URL.Path, "/")
	parts := strings.Split(trimmedPath, "/")
	last := parts[len(parts)-1]
	if strings.Contains(last, "@") {
		return last
	}
	return ""
}

func sslFlag(socketType string) string {
	if socketType == "SSL/TLS" {
		return "on"
	}
	return "off"
}

// handleMicrosoftAutodiscover serves the XML file for Outlook and other clients
// that follow the Microsoft Autodiscover standard.
func handleMicrosoftAutodiscover(w http.ResponseWriter, r *http.Request) {
	email := extractMicrosoftEmail(w, r)
	if email == "" {
		http.Error(w, "Could not determine email address from request", http.StatusBadRequest)
		return
	}

	if _, ok := validateAutodiscoveryEmail(email); !ok {
		http.Error(w, "Invalid email address", http.StatusBadRequest)
		return
	}

	protocols := []msProtocol{
		{
			Type:           "IMAP",
			Server:         globalConfig.Autodiscovery.IMAP.Hostname,
			Port:           globalConfig.Autodiscovery.IMAP.Port,
			LoginName:      email,
			DomainRequired: "off",
			SPA:            "off",
			SSL:            sslFlag(globalConfig.Autodiscovery.IMAP.SocketType),
			AuthRequired:   "on",
		},
	}
	if globalConfig.Autodiscovery.POP3.Hostname != "" {
		protocols = append(protocols, msProtocol{
			Type:           "POP3",
			Server:         globalConfig.Autodiscovery.POP3.Hostname,
			Port:           globalConfig.Autodiscovery.POP3.Port,
			LoginName:      email,
			DomainRequired: "off",
			SPA:            "off",
			SSL:            sslFlag(globalConfig.Autodiscovery.POP3.SocketType),
			AuthRequired:   "on",
		})
	}
	protocols = append(protocols, msProtocol{
		Type:           "SMTP",
		Server:         globalConfig.Autodiscovery.SMTP.Hostname,
		Port:           globalConfig.Autodiscovery.SMTP.Port,
		LoginName:      email,
		DomainRequired: "off",
		SPA:            "off",
		Encryption:     globalConfig.Autodiscovery.SMTP.SocketType,
		AuthRequired:   "on",
		UsePOPAuth:     "off",
		SMTPLast:       "off",
	})

	resp := msAutodiscoverResponse{
		XMLNS: "http://schemas.microsoft.com/exchange/autodiscover/responseschema/2006",
		Response: msResponse{
			XMLNS: "http://schemas.microsoft.com/exchange/autodiscover/outlook/responseschema/2006a",
			Account: msAccount{
				AccountType: "email",
				Action:      "settings",
				Protocols:   protocols,
			},
		},
	}

	out, err := xml.MarshalIndent(resp, "", "  ")
	if err != nil {
		log.Printf("Error encoding Microsoft Autodiscover XML for %q: %v", email, err) //nolint:gosec // email is validated by validateAutodiscoveryEmail against control chars
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/xml; charset=utf-8")
	_, _ = w.Write([]byte(xml.Header))
	_, _ = w.Write(out)
}
