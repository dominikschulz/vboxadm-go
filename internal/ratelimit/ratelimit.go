package ratelimit

import (
	"container/list"
	"log"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	"golang.org/x/time/rate"
)

const (
	DefaultMaxEntries = 10000
	DefaultEntryTTL   = 15 * time.Minute
	DefaultBurst      = 5
	DefaultRateEvery  = time.Minute
)

var (
	authFailuresTotal = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "vboxadm_auth_failures_total",
			Help: "Total authentication failures tracked by the dual-axis brute-force limiter.",
		},
		[]string{"service", "reason"},
	)

	authLockoutsTotal = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "vboxadm_auth_lockouts_total",
			Help: "Total authentication requests blocked by IP or account brute-force limits.",
		},
		[]string{"axis", "service"},
	)
)

// Options configures a bounded dual-axis brute-force Tracker.
type Options struct {
	MaxIPEntries      int
	MaxAccountEntries int
	EntryTTL          time.Duration
	IPRateEvery       time.Duration
	IPBurst           int
	AccountRateEvery  time.Duration
	AccountBurst      int
	Now               func() time.Time
}

// Decision describes whether an auth attempt is permitted, tarpitted, or locked out.
type Decision struct {
	Allowed    bool
	BlockedBy  string // "", "ip", or "account"
	RetryAfter time.Duration
	Tarpit     time.Duration
	Failures   int
}

type bucketEntry struct {
	key         string
	limiter     *rate.Limiter
	failures    int
	lastSeen    time.Time
	lockedUntil time.Time
}

// boundedStore implements a capacity-bounded, TTL-aware map with deterministic oldest-entry eviction.
type boundedStore struct {
	maxEntries int
	ttl        time.Duration
	rateEvery  time.Duration
	burst      int
	order      *list.List
	entries    map[string]*list.Element
}

func newBoundedStore(maxEntries int, ttl, rateEvery time.Duration, burst int) *boundedStore {
	if maxEntries <= 0 {
		maxEntries = DefaultMaxEntries
	}
	if ttl <= 0 {
		ttl = DefaultEntryTTL
	}
	if rateEvery <= 0 {
		rateEvery = DefaultRateEvery
	}
	if burst <= 0 {
		burst = DefaultBurst
	}
	return &boundedStore{
		maxEntries: maxEntries,
		ttl:        ttl,
		rateEvery:  rateEvery,
		burst:      burst,
		order:      list.New(),
		entries:    make(map[string]*list.Element),
	}
}

func bucketEntryFromElement(elem *list.Element) (*bucketEntry, bool) {
	if elem == nil {
		return nil, false
	}
	entry, ok := elem.Value.(*bucketEntry)
	return entry, ok
}

func (s *boundedStore) evictExpiredLocked(now time.Time) {
	// Walk from oldest (back) while expired.
	for back := s.order.Back(); back != nil; {
		prev := back.Prev()
		entry, ok := bucketEntryFromElement(back)
		if !ok {
			s.order.Remove(back)
			back = prev
			continue
		}
		if now.Sub(entry.lastSeen) > s.ttl && now.After(entry.lockedUntil) {
			delete(s.entries, entry.key)
			s.order.Remove(back)
		} else {
			break
		}
		back = prev
	}
}

func (s *boundedStore) getOrCreateLocked(key string, now time.Time) *bucketEntry {
	s.evictExpiredLocked(now)
	if elem, ok := s.entries[key]; ok {
		if entry, ok := bucketEntryFromElement(elem); ok {
			if now.Sub(entry.lastSeen) > s.ttl && now.After(entry.lockedUntil) {
				entry.failures = 0
				entry.lockedUntil = time.Time{}
				entry.limiter = rate.NewLimiter(rate.Every(s.rateEvery), s.burst)
			}
			entry.lastSeen = now
			s.order.MoveToFront(elem)
			return entry
		}
		delete(s.entries, key)
		s.order.Remove(elem)
	}
	// Deterministic oldest-entry eviction when at capacity.
	for s.order.Len() >= s.maxEntries {
		oldest := s.order.Back()
		if oldest == nil {
			break
		}
		if ev, ok := bucketEntryFromElement(oldest); ok {
			delete(s.entries, ev.key)
		}
		s.order.Remove(oldest)
	}
	entry := &bucketEntry{
		key:      key,
		limiter:  rate.NewLimiter(rate.Every(s.rateEvery), s.burst),
		lastSeen: now,
	}
	elem := s.order.PushFront(entry)
	s.entries[key] = elem
	return entry
}

func (s *boundedStore) peekLocked(key string, now time.Time) *bucketEntry {
	elem, ok := s.entries[key]
	if !ok {
		return nil
	}
	entry, ok := bucketEntryFromElement(elem)
	if !ok {
		delete(s.entries, key)
		s.order.Remove(elem)
		return nil
	}
	if now.Sub(entry.lastSeen) > s.ttl && now.After(entry.lockedUntil) {
		delete(s.entries, key)
		s.order.Remove(elem)
		return nil
	}
	return entry
}

func (s *boundedStore) resetLocked(key string) {
	if elem, ok := s.entries[key]; ok {
		if entry, ok := bucketEntryFromElement(elem); ok {
			entry.failures = 0
			entry.lockedUntil = time.Time{}
			entry.limiter = rate.NewLimiter(rate.Every(s.rateEvery), s.burst)
		}
	}
}

func (s *boundedStore) lenLocked() int {
	return len(s.entries)
}

// Tracker enforces dual-axis (IP + account) brute-force protection with deterministic bounded memory,
// progressive exponential lockouts, Prometheus metrics, and SIEM/Fail2Ban-friendly stdout logs.
type Tracker struct {
	mu       sync.Mutex
	ips      *boundedStore
	accounts *boundedStore
	nowFn    func() time.Time
}

// New creates a new dual-axis brute-force Tracker.
func New(opts Options) *Tracker {
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	ipRate := opts.IPRateEvery
	if ipRate <= 0 {
		ipRate = 12 * time.Second // 5 req/min sustained
	}
	ipBurst := opts.IPBurst
	if ipBurst <= 0 {
		ipBurst = 10
	}
	acctRate := opts.AccountRateEvery
	if acctRate <= 0 {
		acctRate = 15 * time.Second // 4 req/min sustained per account
	}
	acctBurst := opts.AccountBurst
	if acctBurst <= 0 {
		acctBurst = 6
	}
	return &Tracker{
		ips:      newBoundedStore(opts.MaxIPEntries, opts.EntryTTL, ipRate, ipBurst),
		accounts: newBoundedStore(opts.MaxAccountEntries, opts.EntryTTL, acctRate, acctBurst),
		nowFn:    nowFn,
	}
}

// NormalizeIPKey normalizes IPv4 to /32 and IPv6 to /64 subnet prefix for rate limiting.
// Returns "" when rawIP is empty or not a valid IP address so callers skip IP-axis tracking
// instead of pooling unrelated no-IP requests into a shared bucket.
func NormalizeIPKey(rawIP string) string {
	rawIP = strings.TrimSpace(rawIP)
	if rawIP == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(rawIP); err == nil {
		rawIP = host
	}
	ni := net.ParseIP(rawIP)
	if ni == nil {
		return ""
	}
	if v4 := ni.To4(); v4 != nil {
		return v4.String()
	}
	return ni.Mask(net.CIDRMask(64, 128)).String()
}

// NormalizeAccountKey canonicalizes an email/account identifier for per-account rate limiting.
func NormalizeAccountKey(account string) string {
	return strings.ToLower(strings.TrimSpace(account))
}

// sanitizeLogToken strips control characters and whitespace so user-controlled fields
// cannot inject fake AUTH_FAILURE lines into stdout / Fail2Ban / SIEM logs.
func sanitizeLogToken(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s) && b.Len() < 128; i++ {
		c := s[i]
		if c <= 0x20 || c == 0x7f {
			b.WriteByte('_')
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}

// BackoffForFailures computes progressive exponential lockout duration for consecutive failures.
func BackoffForFailures(failures int) time.Duration {
	switch {
	case failures < 5:
		return 0
	case failures == 5:
		return 5 * time.Second
	case failures == 6:
		return 15 * time.Second
	case failures == 7:
		return 45 * time.Second
	case failures == 8:
		return 2 * time.Minute
	case failures == 9:
		return 5 * time.Minute
	default:
		return 15 * time.Minute
	}
}

// TarpitForFailures computes a soft tarpit delay (used by Dovecot auth_policy) before full ban.
func TarpitForFailures(failures int) time.Duration {
	switch {
	case failures < 3:
		return 0
	case failures == 3:
		return 1 * time.Second
	case failures == 4:
		return 3 * time.Second
	default:
		return 5 * time.Second
	}
}

// Check evaluates whether an auth attempt for (ip, account) should be permitted without consuming a failure.
func (t *Tracker) Check(rawIP, account, service string) Decision {
	now := t.nowFn()
	ipKey := NormalizeIPKey(rawIP)
	acctKey := NormalizeAccountKey(account)
	if service == "" {
		service = "web"
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	maxFailures := 0
	if ipKey != "" {
		ipEntry := t.ips.getOrCreateLocked(ipKey, now)
		if now.Before(ipEntry.lockedUntil) {
			authLockoutsTotal.WithLabelValues("ip", service).Inc()
			return Decision{
				Allowed:    false,
				BlockedBy:  "ip",
				RetryAfter: ipEntry.lockedUntil.Sub(now),
				Tarpit:     TarpitForFailures(ipEntry.failures),
				Failures:   ipEntry.failures,
			}
		}
		if !ipEntry.limiter.AllowN(now, 1) {
			authLockoutsTotal.WithLabelValues("ip", service).Inc()
			return Decision{
				Allowed:    false,
				BlockedBy:  "ip",
				RetryAfter: time.Second * 15,
				Tarpit:     TarpitForFailures(ipEntry.failures),
				Failures:   ipEntry.failures,
			}
		}
		maxFailures = ipEntry.failures
	}
	if acctKey != "" {
		acctEntry := t.accounts.getOrCreateLocked(acctKey, now)
		if acctEntry.failures > maxFailures {
			maxFailures = acctEntry.failures
		}
		if now.Before(acctEntry.lockedUntil) {
			authLockoutsTotal.WithLabelValues("account", service).Inc()
			return Decision{
				Allowed:    false,
				BlockedBy:  "account",
				RetryAfter: acctEntry.lockedUntil.Sub(now),
				Tarpit:     TarpitForFailures(acctEntry.failures),
				Failures:   acctEntry.failures,
			}
		}
		if !acctEntry.limiter.AllowN(now, 1) {
			authLockoutsTotal.WithLabelValues("account", service).Inc()
			return Decision{
				Allowed:    false,
				BlockedBy:  "account",
				RetryAfter: time.Second * 15,
				Tarpit:     TarpitForFailures(acctEntry.failures),
				Failures:   acctEntry.failures,
			}
		}
	}

	return Decision{
		Allowed:  true,
		Tarpit:   TarpitForFailures(maxFailures),
		Failures: maxFailures,
	}
}

// PeekStatus checks lockout / tarpit state without consuming token bucket capacity (ideal for Dovecot auth_policy allow).
func (t *Tracker) PeekStatus(rawIP, account, service string) Decision {
	now := t.nowFn()
	ipKey := NormalizeIPKey(rawIP)
	acctKey := NormalizeAccountKey(account)
	if service == "" {
		service = "dovecot"
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	maxFailures := 0
	if ipKey != "" {
		if ipEntry := t.ips.peekLocked(ipKey, now); ipEntry != nil {
			maxFailures = ipEntry.failures
			if now.Before(ipEntry.lockedUntil) {
				authLockoutsTotal.WithLabelValues("ip", service).Inc()
				return Decision{
					Allowed:    false,
					BlockedBy:  "ip",
					RetryAfter: ipEntry.lockedUntil.Sub(now),
					Tarpit:     TarpitForFailures(ipEntry.failures),
					Failures:   ipEntry.failures,
				}
			}
		}
	}
	if acctKey != "" {
		if acctEntry := t.accounts.peekLocked(acctKey, now); acctEntry != nil {
			if acctEntry.failures > maxFailures {
				maxFailures = acctEntry.failures
			}
			if now.Before(acctEntry.lockedUntil) {
				authLockoutsTotal.WithLabelValues("account", service).Inc()
				return Decision{
					Allowed:    false,
					BlockedBy:  "account",
					RetryAfter: acctEntry.lockedUntil.Sub(now),
					Tarpit:     TarpitForFailures(acctEntry.failures),
					Failures:   acctEntry.failures,
				}
			}
		}
	}

	return Decision{
		Allowed:  true,
		Tarpit:   TarpitForFailures(maxFailures),
		Failures: maxFailures,
	}
}

// RecordFailure records a failed authentication attempt across both IP and account axes,
// updating exponential lockout timers, Prometheus metrics, and Fail2Ban-friendly logs.
func (t *Tracker) RecordFailure(rawIP, account, service, reason string) Decision {
	now := t.nowFn()
	ipKey := NormalizeIPKey(rawIP)
	acctKey := NormalizeAccountKey(account)
	if service == "" {
		service = "web"
	}
	if reason == "" {
		reason = "invalid_credentials"
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	maxFailures := 0
	var maxLockout time.Duration
	blockedBy := ""
	if ipKey != "" {
		ipEntry := t.ips.getOrCreateLocked(ipKey, now)
		ipEntry.failures++
		ipLockout := BackoffForFailures(ipEntry.failures)
		if ipLockout > 0 {
			ipEntry.lockedUntil = now.Add(ipLockout)
			blockedBy = "ip"
		}
		maxFailures = ipEntry.failures
		maxLockout = ipLockout
	}

	if acctKey != "" {
		acctEntry := t.accounts.getOrCreateLocked(acctKey, now)
		acctEntry.failures++
		acctLockout := BackoffForFailures(acctEntry.failures)
		if acctLockout > 0 {
			acctEntry.lockedUntil = now.Add(acctLockout)
		}
		if acctEntry.failures > maxFailures {
			maxFailures = acctEntry.failures
		}
		if acctLockout > maxLockout {
			maxLockout = acctLockout
			blockedBy = "account"
		}
	}

	logIP := ipKey
	if logIP == "" {
		logIP = "unknown"
	}
	authFailuresTotal.WithLabelValues(service, reason).Inc()
	log.Printf("AUTH_FAILURE service=%s reason=%s ip=%s account=%s failures=%d lockout_sec=%d",
		sanitizeLogToken(service), sanitizeLogToken(reason), logIP, sanitizeLogToken(acctKey), maxFailures, int(maxLockout.Seconds()))

	return Decision{
		Allowed:    maxLockout == 0,
		BlockedBy:  blockedBy,
		RetryAfter: maxLockout,
		Tarpit:     TarpitForFailures(maxFailures),
		Failures:   maxFailures,
	}
}

// RecordSuccess clears the failure streak for the authenticated account (and eases IP lockout on success).
func (t *Tracker) RecordSuccess(rawIP, account string) {
	acctKey := NormalizeAccountKey(account)
	ipKey := NormalizeIPKey(rawIP)

	t.mu.Lock()
	defer t.mu.Unlock()
	if acctKey != "" {
		t.accounts.resetLocked(acctKey)
	}
	if ipKey != "" {
		if elem, ok := t.ips.entries[ipKey]; ok {
			if entry, ok := bucketEntryFromElement(elem); ok {
				if entry.failures > 0 {
					entry.failures--
				}
				if entry.failures < 5 {
					entry.lockedUntil = time.Time{}
				}
			}
		}
	}
}

// Stats returns the current entry counts in the IP and account stores (useful for diagnostics/tests).
func (t *Tracker) Stats() (ipEntries, accountEntries int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.ips.lenLocked(), t.accounts.lenLocked()
}

// ClearIP removes any rate-limit / lockout state for a single IP (or IPv6 /64 subnet).
// Returns true if an entry existed and was removed.
func (t *Tracker) ClearIP(rawIP string) bool {
	ipKey := NormalizeIPKey(rawIP)
	if ipKey == "" {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if elem, ok := t.ips.entries[ipKey]; ok {
		delete(t.ips.entries, ipKey)
		t.ips.order.Remove(elem)
		return true
	}
	return false
}

// ClearAccount removes any rate-limit / lockout state for a single account.
// Returns true if an entry existed and was removed.
func (t *Tracker) ClearAccount(account string) bool {
	acctKey := NormalizeAccountKey(account)
	if acctKey == "" {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if elem, ok := t.accounts.entries[acctKey]; ok {
		delete(t.accounts.entries, acctKey)
		t.accounts.order.Remove(elem)
		return true
	}
	return false
}

// Reset clears all tracked entries (primarily for tests and admin rate-limit resets).
func (t *Tracker) Reset() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.ips.order.Init()
	t.ips.entries = make(map[string]*list.Element)
	t.accounts.order.Init()
	t.accounts.entries = make(map[string]*list.Element)
}
