package i18n

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestCatalogParity(t *testing.T) {
	enKeys := CatalogKeys("en")
	deKeys := CatalogKeys("de")
	if len(enKeys) == 0 {
		t.Fatal("en catalog is empty")
	}

	enSet := make(map[string]bool, len(enKeys))
	for _, k := range enKeys {
		enSet[k] = true
	}
	deSet := make(map[string]bool, len(deKeys))
	for _, k := range deKeys {
		deSet[k] = true
	}

	for _, k := range enKeys {
		if !deSet[k] {
			t.Errorf("key %q present in en.yml but missing in de.yml", k)
		}
	}
	for _, k := range deKeys {
		if !enSet[k] {
			t.Errorf("key %q present in de.yml but missing in en.yml", k)
		}
	}
}

func TestResolveLocaleAndNegotiation(t *testing.T) {
	tests := []struct {
		name          string
		url           string
		cookie        string
		acceptLang    string
		defaultLocale string
		want          string
	}{
		{
			name:          "defaults to en when nothing specified",
			url:           "/domains",
			defaultLocale: "",
			want:          "en",
		},
		{
			name:          "uses configured default_locale de",
			url:           "/domains",
			defaultLocale: "de",
			want:          "de",
		},
		{
			name:          "Accept-Language negotiates de with regional subtag",
			url:           "/domains",
			acceptLang:    "de-DE,de;q=0.9,en-US;q=0.8",
			defaultLocale: "en",
			want:          "de",
		},
		{
			name:          "Accept-Language respects q-weights over unsupported first language",
			url:           "/domains",
			acceptLang:    "fr-CH, de;q=0.7, en;q=0.9",
			defaultLocale: "de",
			want:          "en",
		},
		{
			name:          "cookie overrides Accept-Language",
			url:           "/domains",
			cookie:        "de",
			acceptLang:    "en-US,en;q=0.9",
			defaultLocale: "en",
			want:          "de",
		},
		{
			name:          "query param overrides cookie and Accept-Language",
			url:           "/domains?lang=en",
			cookie:        "de",
			acceptLang:    "de-DE",
			defaultLocale: "de",
			want:          "en",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.url, nil)
			if tc.acceptLang != "" {
				req.Header.Set("Accept-Language", tc.acceptLang)
			}
			if tc.cookie != "" {
				req.AddCookie(&http.Cookie{Name: CookieName, Value: tc.cookie})
			}
			if got := ResolveLocale(req, tc.defaultLocale); got != tc.want {
				t.Errorf("ResolveLocale() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestTranslationFormattingAndFallback(t *testing.T) {
	if got := T("de", "nav.mailboxes"); got != "Postfächer" {
		t.Errorf("T(de, nav.mailboxes) = %q, want Postfächer", got)
	}
	if got := T("en", "domains.flash_created", "example.org"); got != `Domain "example.org" created successfully.` {
		t.Errorf("unexpected formatted string: %q", got)
	}
	if got := T("de", "missing.unknown.key"); got != "missing.unknown.key" {
		t.Errorf("expected fallback to raw key, got %q", got)
	}
}
