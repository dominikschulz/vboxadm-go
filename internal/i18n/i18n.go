package i18n

import (
	"embed"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// CookieName is the HTTP cookie storing the user's preferred UI language.
const CookieName = "vboxadm_lang"

//go:embed locales/*.yml
var localeFS embed.FS

// SupportedLocales lists the available UI locales in display order.
var SupportedLocales = []string{"en", "de"}

var catalogs map[string]map[string]string

func init() {
	catalogs = make(map[string]map[string]string, len(SupportedLocales))
	for _, loc := range SupportedLocales {
		raw, err := localeFS.ReadFile("locales/" + loc + ".yml")
		if err != nil {
			panic(fmt.Sprintf("i18n: missing embedded catalog for %q: %v", loc, err))
		}
		var entries map[string]string
		if err := yaml.Unmarshal(raw, &entries); err != nil {
			panic(fmt.Sprintf("i18n: invalid YAML in %q catalog: %v", loc, err))
		}
		catalogs[loc] = entries
	}
}

// IsSupported reports whether lang is a supported locale code ("en" or "de").
func IsSupported(lang string) bool {
	norm := normalizePrimaryTag(lang)
	return slices.Contains(SupportedLocales, norm)
}

// NormalizeLocale normalizes a raw locale tag ("de-DE", "EN", etc.) to a supported locale, or "" if unsupported.
func NormalizeLocale(lang string) string {
	norm := normalizePrimaryTag(lang)
	for _, sup := range SupportedLocales {
		if norm == sup {
			return sup
		}
	}
	return ""
}

func normalizePrimaryTag(tag string) string {
	t := strings.ToLower(strings.TrimSpace(tag))
	if t == "" {
		return ""
	}
	t = strings.ReplaceAll(t, "_", "-")
	if idx := strings.IndexByte(t, '-'); idx > 0 {
		t = t[:idx]
	}
	return t
}

type weightedLang struct {
	tag   string
	q     float64
	order int
}

// ParseAcceptLanguage negotiates the highest-priority supported locale from an HTTP Accept-Language header.
func ParseAcceptLanguage(header string) string {
	header = strings.TrimSpace(header)
	if header == "" {
		return ""
	}
	parts := strings.Split(header, ",")
	candidates := make([]weightedLang, 0, len(parts))
	for idx, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		segments := strings.Split(part, ";")
		rawTag := strings.TrimSpace(segments[0])
		q := 1.0
		for _, param := range segments[1:] {
			param = strings.TrimSpace(param)
			if strings.HasPrefix(strings.ToLower(param), "q=") {
				if parsed, err := strconv.ParseFloat(strings.TrimSpace(param[2:]), 64); err == nil {
					q = parsed
				}
			}
		}
		if q <= 0 {
			continue
		}
		candidates = append(candidates, weightedLang{
			tag:   rawTag,
			q:     q,
			order: idx,
		})
	}
	sort.SliceStable(candidates, func(i, j int) bool {
		if candidates[i].q == candidates[j].q {
			return candidates[i].order < candidates[j].order
		}
		return candidates[i].q > candidates[j].q
	})
	for _, c := range candidates {
		if loc := NormalizeLocale(c.tag); loc != "" {
			return loc
		}
	}
	return ""
}

// ResolveLocale determines the active UI locale for r using:
//  1. Explicit ?lang= query parameter
//  2. vboxadm_lang preference cookie
//  3. Accept-Language HTTP header negotiation
//  4. Configured defaultLocale (falling back to "en")
func ResolveLocale(r *http.Request, defaultLocale string) string {
	fallback := NormalizeLocale(defaultLocale)
	if fallback == "" {
		fallback = "en"
	}
	if r == nil {
		return fallback
	}
	if r.URL != nil {
		if qLang := NormalizeLocale(r.URL.Query().Get("lang")); qLang != "" {
			return qLang
		}
	}
	if c, err := r.Cookie(CookieName); err == nil {
		if cLang := NormalizeLocale(c.Value); cLang != "" {
			return cLang
		}
	}
	if aLang := ParseAcceptLanguage(r.Header.Get("Accept-Language")); aLang != "" {
		return aLang
	}
	return fallback
}

// SetLangCookie writes the user's preferred language cookie.
func SetLangCookie(w http.ResponseWriter, lang string, secure bool) {
	loc := NormalizeLocale(lang)
	if loc == "" {
		loc = "en"
	}
	http.SetCookie(w, &http.Cookie{
		Name:     CookieName,
		Value:    loc,
		Path:     "/",
		MaxAge:   365 * 24 * 60 * 60,
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
	})
}

// T translates key in the requested locale with optional fmt.Sprintf arguments.
// Falls back to English and finally to the raw key if missing.
func T(locale, key string, args ...any) string {
	loc := NormalizeLocale(locale)
	if loc == "" {
		loc = "en"
	}
	msg, ok := catalogs[loc][key]
	if !ok {
		msg, ok = catalogs["en"][key]
	}
	if !ok {
		msg = key
	}
	if len(args) > 0 {
		return fmt.Sprintf(msg, args...)
	}
	return msg
}

// TR resolves the locale from r and translates key.
func TR(r *http.Request, defaultLocale, key string, args ...any) string {
	return T(ResolveLocale(r, defaultLocale), key, args...)
}

// CatalogKeys returns all keys defined in a locale's catalog (used in tests to verify parity).
func CatalogKeys(locale string) []string {
	cat := catalogs[locale]
	keys := make([]string, 0, len(cat))
	for k := range cat {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
