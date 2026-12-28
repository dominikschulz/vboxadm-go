package ratelimit

import (
	"container/list"
	"log"
	"math"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	"golang.org/x/time/rate"
)

const (
	DefaultMaxEntries          = 10000
	DefaultEntryTTL            = 15 * time.Minute
	DefaultBurst               = 5
	DefaultRateEvery           = time.Minute
	DefaultKnownGoodTTL        = 7 * 24 * time.Hour
	DefaultMaxKnownGoodEntries = DefaultMaxEntries
	maxInspectKnownGoodIPs     = 10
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
	MaxIPEntries        int
	MaxAccountEntries   int
	MaxKnownGoodEntries int
	EntryTTL            time.Duration
	KnownGoodTTL        time.Duration
	IPRateEvery         time.Duration
	IPBurst             int
	AccountRateEvery    time.Duration
	AccountBurst        int
	Now                 func() time.Time
}

// Decision describes whether an auth attempt is permitted, tarpitted, or locked out.
type Decision struct {
	Allowed    bool
	BlockedBy  string // "", "ip", or "account"
	LimitType  string // "", "lockout", or "rate"
	RetryAfter time.Duration
	Tarpit     time.Duration
	Failures   int
	KnownGood  bool
}

// AxisStatus is a read-only diagnostic snapshot of a single rate-limit axis (IP or account).
type AxisStatus struct {
	Key           string  `json:"key"`
	Tracked       bool    `json:"tracked"`
	Failures      int     `json:"failures"`
	Locked        bool    `json:"locked"`
	LockedUntil   string  `json:"locked_until,omitempty"`
	RetryAfterSec int     `json:"retry_after_sec,omitempty"`
	TarpitSec     int     `json:"tarpit_sec,omitempty"`
	Tokens        float64 `json:"tokens"`
	Burst         int     `json:"burst"`
	RateEverySec  int     `json:"rate_every_sec"`
	TokenDepleted bool    `json:"token_depleted"`
	LastSeen      string  `json:"last_seen,omitempty"`
}

// KnownGoodIP records a normalized IP (or IPv6 /64) that recently authenticated successfully for an account.
type KnownGoodIP struct {
	IP          string `json:"ip"`
	LastSuccess string `json:"last_success"`
}

// StatusSnapshot is a complete read-only diagnostic view across all rate-limiter axes.
type StatusSnapshot struct {
	Account                *AxisStatus   `json:"account,omitempty"`
	IP                     *AxisStatus   `json:"ip,omitempty"`
	KnownGood              bool          `json:"known_good"`
	KnownGoodLastSuccess   string        `json:"known_good_last_success,omitempty"`
	KnownGoodIPs           []KnownGoodIP `json:"known_good_ips,omitempty"`
	EffectiveAllowed       bool          `json:"effective_allowed"`
	EffectiveBlockedBy     string        `json:"effective_blocked_by,omitempty"`
	EffectiveLimitType     string        `json:"effective_limit_type,omitempty"`
	EffectiveRetryAfterSec int           `json:"effective_retry_after_sec,omitempty"`
	EffectiveTarpitSec     int           `json:"effective_tarpit_sec,omitempty"`
	TotalTrackedIPs        int           `json:"total_tracked_ips"`
	TotalTrackedAccounts   int           `json:"total_tracked_accounts"`
	TotalKnownGood         int           `json:"total_known_good"`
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

type knownGoodEntry struct {
	key         string
	ipKey       string
	acctKey     string
	lastSuccess time.Time
}

// knownGoodStore tracks (ip, account) pairs that recently authenticated successfully.
// Known-good clients bypass account-axis lockouts caused by distributed brute-force attacks
// from other IPs while remaining fully subject to IP-axis limits and immediate revocation on failure.
type knownGoodStore struct {
	maxEntries int
	ttl        time.Duration
	order      *list.List
	entries    map[string]*list.Element
}

func newKnownGoodStore(maxEntries int, ttl time.Duration) *knownGoodStore {
	if maxEntries <= 0 {
		maxEntries = DefaultMaxKnownGoodEntries
	}
	if ttl <= 0 {
		ttl = DefaultKnownGoodTTL
	}
	return &knownGoodStore{
		maxEntries: maxEntries,
		ttl:        ttl,
		order:      list.New(),
		entries:    make(map[string]*list.Element),
	}
}

func knownGoodKey(ipKey, acctKey string) string {
	return ipKey + "\x00" + acctKey
}

func knownGoodFromElement(elem *list.Element) (*knownGoodEntry, bool) {
	if elem == nil {
		return nil, false
	}
	entry, ok := elem.Value.(*knownGoodEntry)
	return entry, ok
}

func (s *knownGoodStore) evictExpiredLocked(now time.Time) {
	for back := s.order.Back(); back != nil; {
		prev := back.Prev()
		entry, ok := knownGoodFromElement(back)
		if !ok {
			s.order.Remove(back)
			back = prev
			continue
		}
		if now.Sub(entry.lastSuccess) > s.ttl {
			delete(s.entries, entry.key)
			s.order.Remove(back)
		} else {
			break
		}
		back = prev
	}
}

func (s *knownGoodStore) recordLocked(ipKey, acctKey string, now time.Time) {
	if ipKey == "" || acctKey == "" {
		return
	}
	s.evictExpiredLocked(now)
	key := knownGoodKey(ipKey, acctKey)
	if elem, ok := s.entries[key]; ok {
		if entry, ok := knownGoodFromElement(elem); ok {
			entry.lastSuccess = now
			s.order.MoveToFront(elem)
			return
		}
		delete(s.entries, key)
		s.order.Remove(elem)
	}
	for s.order.Len() >= s.maxEntries {
		oldest := s.order.Back()
		if oldest == nil {
			break
		}
		if ev, ok := knownGoodFromElement(oldest); ok {
			delete(s.entries, ev.key)
		}
		s.order.Remove(oldest)
	}
	entry := &knownGoodEntry{
		key:         key,
		ipKey:       ipKey,
		acctKey:     acctKey,
		lastSuccess: now,
	}
	elem := s.order.PushFront(entry)
	s.entries[key] = elem
}

func (s *knownGoodStore) peekLocked(ipKey, acctKey string, now time.Time) *knownGoodEntry {
	if ipKey == "" || acctKey == "" {
		return nil
	}
	key := knownGoodKey(ipKey, acctKey)
	elem, ok := s.entries[key]
	if !ok {
		return nil
	}
	entry, ok := knownGoodFromElement(elem)
	if !ok {
		delete(s.entries, key)
		s.order.Remove(elem)
		return nil
	}
	if now.Sub(entry.lastSuccess) > s.ttl {
		delete(s.entries, key)
		s.order.Remove(elem)
		return nil
	}
	return entry
}

func (s *knownGoodStore) revokeLocked(ipKey, acctKey string) {
	if ipKey == "" || acctKey == "" {
		return
	}
	key := knownGoodKey(ipKey, acctKey)
	if elem, ok := s.entries[key]; ok {
		delete(s.entries, key)
		s.order.Remove(elem)
	}
}

func (s *knownGoodStore) listForAccountLocked(acctKey string, now time.Time, limit int) []KnownGoodIP {
	if acctKey == "" || limit <= 0 {
		return nil
	}
	s.evictExpiredLocked(now)
	var out []KnownGoodIP
	for elem := s.order.Front(); elem != nil && len(out) < limit; elem = elem.Next() {
		entry, ok := knownGoodFromElement(elem)
		if !ok || entry.acctKey != acctKey {
			continue
		}
		if now.Sub(entry.lastSuccess) > s.ttl {
			continue
		}
		out = append(out, KnownGoodIP{
			IP:          entry.ipKey,
			LastSuccess: entry.lastSuccess.UTC().Format(time.RFC3339),
		})
	}
	return out
}

func (s *knownGoodStore) clearLocked() {
	s.order.Init()
	s.entries = make(map[string]*list.Element)
}

func (s *knownGoodStore) lenLocked() int {
	return len(s.entries)
}

// Tracker enforces dual-axis (IP + account) brute-force protection with deterministic bounded memory,
// progressive exponential lockouts, known-good client protection against account-lockout DoS,
// Prometheus metrics, and SIEM/Fail2Ban-friendly stdout logs.
type Tracker struct {
	mu        sync.Mutex
	ips       *boundedStore
	accounts  *boundedStore
	knownGood *knownGoodStore
	nowFn     func() time.Time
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
		ips:       newBoundedStore(opts.MaxIPEntries, opts.EntryTTL, ipRate, ipBurst),
		accounts:  newBoundedStore(opts.MaxAccountEntries, opts.EntryTTL, acctRate, acctBurst),
		knownGood: newKnownGoodStore(opts.MaxKnownGoodEntries, opts.KnownGoodTTL),
		nowFn:     nowFn,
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

func retryAfterSeconds(d time.Duration) int {
	if d <= 0 {
		return 0
	}
	return int(math.Ceil(d.Seconds()))
}

func rateRetryAfter(lim *rate.Limiter, now time.Time, fallback time.Duration) time.Duration {
	if lim == nil {
		return fallback
	}
	res := lim.ReserveN(now, 1)
	if !res.OK() {
		return fallback
	}
	delay := res.DelayFrom(now)
	res.CancelAt(now)
	if delay < time.Second {
		return time.Second
	}
	return delay
}

func logRateLimited(service, axis, limitType, ipKey, acctKey string, failures int, retryAfter time.Duration) {
	logIP := ipKey
	if logIP == "" {
		logIP = "unknown"
	}
	log.Printf("AUTH_RATE_LIMITED service=%s axis=%s limit_type=%s ip=%s account=%s failures=%d retry_after_sec=%d",
		sanitizeLogToken(service), sanitizeLogToken(axis), sanitizeLogToken(limitType),
		logIP, sanitizeLogToken(acctKey), failures, retryAfterSeconds(retryAfter))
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
	ipFailures := 0
	if ipKey != "" {
		ipEntry := t.ips.getOrCreateLocked(ipKey, now)
		ipFailures = ipEntry.failures
		if now.Before(ipEntry.lockedUntil) {
			retryAfter := ipEntry.lockedUntil.Sub(now)
			authLockoutsTotal.WithLabelValues("ip", service).Inc()
			logRateLimited(service, "ip", "lockout", ipKey, acctKey, ipEntry.failures, retryAfter)
			return Decision{
				Allowed:    false,
				BlockedBy:  "ip",
				LimitType:  "lockout",
				RetryAfter: retryAfter,
				Tarpit:     TarpitForFailures(ipEntry.failures),
				Failures:   ipEntry.failures,
			}
		}
		if !ipEntry.limiter.AllowN(now, 1) {
			retryAfter := rateRetryAfter(ipEntry.limiter, now, t.ips.rateEvery)
			authLockoutsTotal.WithLabelValues("ip", service).Inc()
			logRateLimited(service, "ip", "rate", ipKey, acctKey, ipEntry.failures, retryAfter)
			return Decision{
				Allowed:    false,
				BlockedBy:  "ip",
				LimitType:  "rate",
				RetryAfter: retryAfter,
				Tarpit:     TarpitForFailures(ipEntry.failures),
				Failures:   ipEntry.failures,
			}
		}
		maxFailures = ipEntry.failures
	}

	// Known-good (ip, account) pairs that have recently authenticated successfully
	// and currently have zero failures on this IP bypass account-axis lockouts/bursts
	// caused by distributed brute-force attacks from other IPs.
	knownGood := ipKey != "" && acctKey != "" && ipFailures == 0 && t.knownGood.peekLocked(ipKey, acctKey, now) != nil

	if acctKey != "" && !knownGood {
		acctEntry := t.accounts.getOrCreateLocked(acctKey, now)
		if acctEntry.failures > maxFailures {
			maxFailures = acctEntry.failures
		}
		if now.Before(acctEntry.lockedUntil) {
			retryAfter := acctEntry.lockedUntil.Sub(now)
			authLockoutsTotal.WithLabelValues("account", service).Inc()
			logRateLimited(service, "account", "lockout", ipKey, acctKey, acctEntry.failures, retryAfter)
			return Decision{
				Allowed:    false,
				BlockedBy:  "account",
				LimitType:  "lockout",
				RetryAfter: retryAfter,
				Tarpit:     TarpitForFailures(acctEntry.failures),
				Failures:   acctEntry.failures,
			}
		}
		if !acctEntry.limiter.AllowN(now, 1) {
			retryAfter := rateRetryAfter(acctEntry.limiter, now, t.accounts.rateEvery)
			authLockoutsTotal.WithLabelValues("account", service).Inc()
			logRateLimited(service, "account", "rate", ipKey, acctKey, acctEntry.failures, retryAfter)
			return Decision{
				Allowed:    false,
				BlockedBy:  "account",
				LimitType:  "rate",
				RetryAfter: retryAfter,
				Tarpit:     TarpitForFailures(acctEntry.failures),
				Failures:   acctEntry.failures,
			}
		}
	}

	return Decision{
		Allowed:   true,
		Tarpit:    TarpitForFailures(maxFailures),
		Failures:  maxFailures,
		KnownGood: knownGood,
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
	ipFailures := 0
	if ipKey != "" {
		if ipEntry := t.ips.peekLocked(ipKey, now); ipEntry != nil {
			ipFailures = ipEntry.failures
			maxFailures = ipEntry.failures
			if now.Before(ipEntry.lockedUntil) {
				authLockoutsTotal.WithLabelValues("ip", service).Inc()
				return Decision{
					Allowed:    false,
					BlockedBy:  "ip",
					LimitType:  "lockout",
					RetryAfter: ipEntry.lockedUntil.Sub(now),
					Tarpit:     TarpitForFailures(ipEntry.failures),
					Failures:   ipEntry.failures,
				}
			}
		}
	}

	knownGood := ipKey != "" && acctKey != "" && ipFailures == 0 && t.knownGood.peekLocked(ipKey, acctKey, now) != nil

	if acctKey != "" && !knownGood {
		if acctEntry := t.accounts.peekLocked(acctKey, now); acctEntry != nil {
			if acctEntry.failures > maxFailures {
				maxFailures = acctEntry.failures
			}
			if now.Before(acctEntry.lockedUntil) {
				authLockoutsTotal.WithLabelValues("account", service).Inc()
				return Decision{
					Allowed:    false,
					BlockedBy:  "account",
					LimitType:  "lockout",
					RetryAfter: acctEntry.lockedUntil.Sub(now),
					Tarpit:     TarpitForFailures(acctEntry.failures),
					Failures:   acctEntry.failures,
				}
			}
		}
	}

	return Decision{
		Allowed:   true,
		Tarpit:    TarpitForFailures(maxFailures),
		Failures:  maxFailures,
		KnownGood: knownGood,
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

	// Any authentication failure from (ip, account) immediately revokes its known-good bypass.
	if ipKey != "" && acctKey != "" {
		t.knownGood.revokeLocked(ipKey, acctKey)
	}

	maxFailures := 0
	ipFailures := 0
	acctFailures := 0
	var maxLockout time.Duration
	blockedBy := ""
	if ipKey != "" {
		ipEntry := t.ips.getOrCreateLocked(ipKey, now)
		ipEntry.failures++
		ipFailures = ipEntry.failures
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
		acctFailures = acctEntry.failures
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
	log.Printf("AUTH_FAILURE service=%s reason=%s ip=%s account=%s failures=%d ip_failures=%d account_failures=%d lockout_sec=%d",
		sanitizeLogToken(service), sanitizeLogToken(reason), logIP, sanitizeLogToken(acctKey),
		maxFailures, ipFailures, acctFailures, int(maxLockout.Seconds()))

	limitType := ""
	if maxLockout > 0 {
		limitType = "lockout"
	}
	return Decision{
		Allowed:    maxLockout == 0,
		BlockedBy:  blockedBy,
		LimitType:  limitType,
		RetryAfter: maxLockout,
		Tarpit:     TarpitForFailures(maxFailures),
		Failures:   maxFailures,
	}
}

// RecordSuccess clears the failure streak for the authenticated account (when not under an active
// external lockout from a known-good client), eases IP lockout, and remembers (ip, account) as known-good.
func (t *Tracker) RecordSuccess(rawIP, account string) {
	now := t.nowFn()
	acctKey := NormalizeAccountKey(account)
	ipKey := NormalizeIPKey(rawIP)

	t.mu.Lock()
	defer t.mu.Unlock()

	wasKnownGood := ipKey != "" && acctKey != "" && t.knownGood.peekLocked(ipKey, acctKey, now) != nil

	if acctKey != "" {
		// If a known-good client succeeds while the account is actively locked out by
		// external brute-forcers, keep the account lockout active against unknown IPs.
		keepAccountLockout := false
		if wasKnownGood {
			if acctEntry := t.accounts.peekLocked(acctKey, now); acctEntry != nil && now.Before(acctEntry.lockedUntil) {
				keepAccountLockout = true
			}
		}
		if !keepAccountLockout {
			t.accounts.resetLocked(acctKey)
		}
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
	if ipKey != "" && acctKey != "" {
		t.knownGood.recordLocked(ipKey, acctKey, now)
	}
}

func inspectAxisLocked(s *boundedStore, key string, now time.Time) *AxisStatus {
	st := &AxisStatus{
		Key:          key,
		Tracked:      false,
		Tokens:       float64(s.burst),
		Burst:        s.burst,
		RateEverySec: int(s.rateEvery.Seconds()),
	}
	entry := s.peekLocked(key, now)
	if entry == nil {
		return st
	}
	st.Tracked = true
	st.Failures = entry.failures
	st.TarpitSec = int(TarpitForFailures(entry.failures).Seconds())
	st.LastSeen = entry.lastSeen.UTC().Format(time.RFC3339)
	if now.Before(entry.lockedUntil) {
		st.Locked = true
		st.LockedUntil = entry.lockedUntil.UTC().Format(time.RFC3339)
		st.RetryAfterSec = retryAfterSeconds(entry.lockedUntil.Sub(now))
	}
	tokens := entry.limiter.TokensAt(now)
	st.Tokens = math.Round(tokens*100) / 100
	if tokens < 1.0 {
		st.TokenDepleted = true
		if st.RetryAfterSec == 0 {
			st.RetryAfterSec = retryAfterSeconds(rateRetryAfter(entry.limiter, now, s.rateEvery))
		}
	}
	return st
}

// Inspect returns a read-only diagnostic snapshot of rate-limit state across IP, account,
// and known-good axes without mutating counters, consuming tokens, or incrementing metrics.
func (t *Tracker) Inspect(rawIP, account string) StatusSnapshot {
	now := t.nowFn()
	ipKey := NormalizeIPKey(rawIP)
	acctKey := NormalizeAccountKey(account)

	t.mu.Lock()
	defer t.mu.Unlock()

	snap := StatusSnapshot{
		EffectiveAllowed:     true,
		TotalTrackedIPs:      t.ips.lenLocked(),
		TotalTrackedAccounts: t.accounts.lenLocked(),
		TotalKnownGood:       t.knownGood.lenLocked(),
	}

	var ipStatus, acctStatus *AxisStatus
	if ipKey != "" {
		ipStatus = inspectAxisLocked(t.ips, ipKey, now)
		snap.IP = ipStatus
	}
	if acctKey != "" {
		acctStatus = inspectAxisLocked(t.accounts, acctKey, now)
		snap.Account = acctStatus
		snap.KnownGoodIPs = t.knownGood.listForAccountLocked(acctKey, now, maxInspectKnownGoodIPs)
	}

	if ipKey != "" && acctKey != "" {
		if kg := t.knownGood.peekLocked(ipKey, acctKey, now); kg != nil && (ipStatus == nil || ipStatus.Failures == 0) {
			snap.KnownGood = true
			snap.KnownGoodLastSuccess = kg.lastSuccess.UTC().Format(time.RFC3339)
		}
	}

	// Compute effective decision matching Check() without mutating state.
	maxFailures := 0
	if ipStatus != nil {
		maxFailures = ipStatus.Failures
		if ipStatus.Locked {
			snap.EffectiveAllowed = false
			snap.EffectiveBlockedBy = "ip"
			snap.EffectiveLimitType = "lockout"
			snap.EffectiveRetryAfterSec = ipStatus.RetryAfterSec
			snap.EffectiveTarpitSec = ipStatus.TarpitSec
			return snap
		}
		if ipStatus.TokenDepleted {
			snap.EffectiveAllowed = false
			snap.EffectiveBlockedBy = "ip"
			snap.EffectiveLimitType = "rate"
			snap.EffectiveRetryAfterSec = ipStatus.RetryAfterSec
			snap.EffectiveTarpitSec = ipStatus.TarpitSec
			return snap
		}
	}

	if acctStatus != nil && !snap.KnownGood {
		if acctStatus.Failures > maxFailures {
			maxFailures = acctStatus.Failures
		}
		if acctStatus.Locked {
			snap.EffectiveAllowed = false
			snap.EffectiveBlockedBy = "account"
			snap.EffectiveLimitType = "lockout"
			snap.EffectiveRetryAfterSec = acctStatus.RetryAfterSec
			snap.EffectiveTarpitSec = acctStatus.TarpitSec
			return snap
		}
		if acctStatus.TokenDepleted {
			snap.EffectiveAllowed = false
			snap.EffectiveBlockedBy = "account"
			snap.EffectiveLimitType = "rate"
			snap.EffectiveRetryAfterSec = acctStatus.RetryAfterSec
			snap.EffectiveTarpitSec = acctStatus.TarpitSec
			return snap
		}
	}

	snap.EffectiveTarpitSec = int(TarpitForFailures(maxFailures).Seconds())
	return snap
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
	t.knownGood.clearLocked()
}
