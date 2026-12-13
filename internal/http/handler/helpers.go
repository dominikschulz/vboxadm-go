package handler

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/dominikschulz/vboxadm-go/internal/authz"
	"github.com/dominikschulz/vboxadm-go/internal/config"
	"github.com/dominikschulz/vboxadm-go/internal/i18n"
	"github.com/dominikschulz/vboxadm-go/internal/model"
	"github.com/dominikschulz/vboxadm-go/internal/session"
	"github.com/dominikschulz/vboxadm-go/internal/store"
)

var allowedPageSizes = []int{10, 25, 50, 100}

// PageSizeOption represents an option in the per-page size selector.
type PageSizeOption struct {
	Size     int
	Selected bool
	URL      string
}

// PageLink represents a numbered page link in the pagination bar.
type PageLink struct {
	Number  int
	Current bool
	URL     string
}

// Pagination holds pagination metadata and pre-built navigation URLs for templates.
type Pagination struct {
	Page       int
	PerPage    int
	TotalCount int
	TotalPages int
	Offset     int
	StartItem  int
	EndItem    int
	HasPrev    bool
	HasNext    bool
	PrevPage   int
	NextPage   int
	PrevURL    string
	NextURL    string
	Pages      []PageLink
	PageSizes  []PageSizeOption
}

// LandingURLForUser returns the appropriate post-login/home destination for a user.
// Regular users are taken directly to their self-service mailbox settings page.
func LandingURLForUser(u session.SessionData) string {
	if !u.IsSiteAdmin && !u.IsDomainAdmin && u.UserID > 0 {
		return fmt.Sprintf("/mailboxes/edit/%d", u.UserID)
	}
	return "/domains"
}

func trMsg(r *http.Request, cfg *config.Config, key string, args ...any) string {
	defLoc := "en"
	if cfg != nil {
		defLoc = cfg.DefaultLocale()
	}
	return i18n.TR(r, defLoc, key, args...)
}

func trErr(r *http.Request, cfg *config.Config, key string, args ...any) error {
	return fmt.Errorf("%s", trMsg(r, cfg, key, args...))
}

// isDuplicateEntryError reports whether err is a MySQL/MariaDB 1062 Duplicate entry error.
func isDuplicateEntryError(err error) bool {
	return store.IsDuplicateEntryError(err)
}

// fetchManagedDomainsForUser returns active domains visible to user according to the CEL policy engine.
// Preserves exact single-domain SQL queries when user is a standard single-domain Domain Admin.
func fetchManagedDomainsForUser(ctx context.Context, st store.DomainStore, az *authz.Engine, allowAll bool) ([]model.Domain, error) {
	user, ok := session.GetUserFromContext(ctx)
	if !ok {
		return nil, errors.New("unauthorized access")
	}
	if allowAll || user.IsSiteAdmin {
		return st.ListActiveDomains(ctx, nil)
	}
	if az != nil && az.HasExtraManagedDomains(user) {
		return st.ListActiveDomainsByNames(ctx, az.ManagedDomains(user))
	}
	if user.IsDomainAdmin {
		domainID := user.DomainID
		return st.ListActiveDomains(ctx, &domainID)
	}
	if az != nil {
		if managed := az.ManagedDomains(user); len(managed) > 0 {
			return st.ListActiveDomainsByNames(ctx, managed)
		}
	}
	return nil, errors.New("forbidden access")
}

func domainNameFromList(domains []model.Domain, domainID int) string {
	for _, d := range domains {
		if d.ID == domainID {
			return d.Name
		}
	}
	return ""
}

func filterManagedDomainSelection(managed []string, requested string) []string {
	req := strings.ToLower(strings.TrimSpace(requested))
	if req == "" {
		return managed
	}
	for _, m := range managed {
		if strings.EqualFold(m, req) {
			return []string{m}
		}
	}
	return managed
}

// parsePagination extracts validated page and per_page values from the request query.
func parsePagination(r *http.Request, defaultPerPage int) (int, int) {
	page, err := strconv.Atoi(r.URL.Query().Get("page"))
	if err != nil || page < 1 {
		page = 1
	}

	perPage := defaultPerPage
	if rawPP := r.URL.Query().Get("per_page"); rawPP != "" {
		if parsed, err := strconv.Atoi(rawPP); err == nil && slices.Contains(allowedPageSizes, parsed) {
			perPage = parsed
		}
	}
	return page, perPage
}

func cloneValues(src url.Values) url.Values {
	dst := make(url.Values, len(src))
	for k, v := range src {
		cp := make([]string, len(v))
		copy(cp, v)
		dst[k] = cp
	}
	return dst
}

func buildURLWithParams(basePath string, params url.Values) string {
	encoded := params.Encode()
	if encoded == "" {
		return basePath
	}
	return basePath + "?" + encoded
}

// buildClearFilterURL returns basePath with the specified query keys (and page) removed.
func buildClearFilterURL(basePath string, query url.Values, keysToRemove ...string) string {
	cp := cloneValues(query)
	for _, k := range keysToRemove {
		cp.Del(k)
	}
	cp.Del("page")
	return buildURLWithParams(basePath, cp)
}

// newPagination computes pagination bounds and builds navigation links preserving filters.
func newPagination(page, perPage, totalCount int, basePath string, query url.Values) Pagination {
	if perPage < 1 {
		perPage = 25
	}
	totalPages := 1
	if totalCount > 0 {
		totalPages = (totalCount + perPage - 1) / perPage
	}
	if page < 1 {
		page = 1
	}
	if page > totalPages {
		page = totalPages
	}

	offset := (page - 1) * perPage
	startItem := 0
	endItem := 0
	if totalCount > 0 {
		startItem = offset + 1
		endItem = min(offset+perPage, totalCount)
	}

	makePageURL := func(targetPage, targetPerPage int) string {
		cp := cloneValues(query)
		if targetPage <= 1 {
			cp.Del("page")
		} else {
			cp.Set("page", strconv.Itoa(targetPage))
		}
		cp.Set("per_page", strconv.Itoa(targetPerPage))
		return buildURLWithParams(basePath, cp)
	}

	p := Pagination{
		Page:       page,
		PerPage:    perPage,
		TotalCount: totalCount,
		TotalPages: totalPages,
		Offset:     offset,
		StartItem:  startItem,
		EndItem:    endItem,
		HasPrev:    page > 1,
		HasNext:    page < totalPages,
		PrevPage:   page - 1,
		NextPage:   page + 1,
	}
	if p.HasPrev {
		p.PrevURL = makePageURL(p.PrevPage, perPage)
	}
	if p.HasNext {
		p.NextURL = makePageURL(p.NextPage, perPage)
	}

	winStart := max(page-2, 1)
	winEnd := winStart + 4
	if winEnd > totalPages {
		winEnd = totalPages
		winStart = max(winEnd-4, 1)
	}
	for i := winStart; i <= winEnd; i++ {
		p.Pages = append(p.Pages, PageLink{
			Number:  i,
			Current: i == page,
			URL:     makePageURL(i, perPage),
		})
	}

	for _, sz := range allowedPageSizes {
		p.PageSizes = append(p.PageSizes, PageSizeOption{
			Size:     sz,
			Selected: sz == perPage,
			URL:      makePageURL(1, sz),
		})
	}

	return p
}
