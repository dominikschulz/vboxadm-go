package dnshealth

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"time"
)

const (
	StatusPass    = "pass"
	StatusWarn    = "warn"
	StatusMissing = "missing"

	defaultLookupTimeout = 3 * time.Second
	dnsTypeTLSA          = 52
	dnsClassIN           = 1
)

// CheckResult describes the outcome of a single DNS security check.
type CheckResult struct {
	Name    string   `json:"name"`
	Status  string   `json:"status"` // "pass", "warn", "missing"
	Records []string `json:"records,omitempty"`
	Detail  string   `json:"detail"`
	Hint    string   `json:"hint,omitempty"`
}

// Report aggregates all DNS security checks for a single domain.
type Report struct {
	Domain    string        `json:"domain"`
	CheckedAt string        `json:"checked_at"`
	Checks    []CheckResult `json:"checks"`
}

// Resolver abstracts DNS lookups so checks can be tested deterministically without external network calls.
type Resolver interface {
	LookupMX(ctx context.Context, name string) ([]*net.MX, error)
	LookupTXT(ctx context.Context, name string) ([]string, error)
	LookupTLSA(ctx context.Context, name string) ([]string, error)
}

// StdlibResolver implements Resolver using Go's standard library net.Resolver plus a minimal
// stdlib UDP DNS query for TLSA (QTYPE=52) records.
type StdlibResolver struct {
	NetResolver *net.Resolver
	DNSServer   string // Optional host:port override for TLSA queries; defaults to /etc/resolv.conf
}

func (r *StdlibResolver) netRes() *net.Resolver {
	if r != nil && r.NetResolver != nil {
		return r.NetResolver
	}
	return net.DefaultResolver
}

func (r *StdlibResolver) LookupMX(ctx context.Context, name string) ([]*net.MX, error) {
	return r.netRes().LookupMX(ctx, name)
}

func (r *StdlibResolver) LookupTXT(ctx context.Context, name string) ([]string, error) {
	return r.netRes().LookupTXT(ctx, name)
}

func (r *StdlibResolver) LookupTLSA(ctx context.Context, name string) ([]string, error) {
	server := ""
	if r != nil {
		server = strings.TrimSpace(r.DNSServer)
	}
	if server == "" {
		server = firstSystemNameserver()
	}
	if server == "" {
		return nil, errors.New("no DNS nameserver configured")
	}
	return queryTLSA(ctx, server, name)
}

// Checker executes bounded-timeout email security DNS health checks for a domain.
type Checker struct {
	Resolver      Resolver
	LookupTimeout time.Duration
}

// NewChecker creates a Checker backed by Go's stdlib DNS resolver.
func NewChecker() *Checker {
	return &Checker{
		Resolver:      &StdlibResolver{},
		LookupTimeout: defaultLookupTimeout,
	}
}

func (c *Checker) timeout() time.Duration {
	if c != nil && c.LookupTimeout > 0 {
		return c.LookupTimeout
	}
	return defaultLookupTimeout
}

func (c *Checker) resolver() Resolver {
	if c != nil && c.Resolver != nil {
		return c.Resolver
	}
	return &StdlibResolver{}
}

// Check runs MX, SPF, DMARC, MTA-STS, TLS-RPT, and DANE/TLSA checks for domain.
func (c *Checker) Check(ctx context.Context, domain string) Report {
	domain = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(domain, ".")))
	res := c.resolver()
	to := c.timeout()

	mxCheck, mxHosts := checkMX(ctx, res, to, domain)
	spfCheck := checkSPF(ctx, res, to, domain)
	dmarcCheck := checkDMARC(ctx, res, to, domain)
	mtaSTSCheck := checkMTASTS(ctx, res, to, domain)
	tlsRPTCheck := checkTLSRPT(ctx, res, to, domain)
	daneCheck := checkDANE(ctx, res, to, mxHosts)

	return Report{
		Domain:    domain,
		CheckedAt: time.Now().UTC().Format(time.RFC3339),
		Checks: []CheckResult{
			mxCheck,
			spfCheck,
			dmarcCheck,
			mtaSTSCheck,
			tlsRPTCheck,
			daneCheck,
		},
	}
}

func checkMX(ctx context.Context, res Resolver, to time.Duration, domain string) (CheckResult, []string) {
	lctx, cancel := context.WithTimeout(ctx, to)
	defer cancel()

	mxs, err := res.LookupMX(lctx, domain)
	if err != nil || len(mxs) == 0 {
		return CheckResult{
			Name:   "MX",
			Status: StatusMissing,
			Detail: "No MX records found.",
			Hint:   fmt.Sprintf("Publish at least one MX record for %s pointing to your mail server.", domain),
		}, nil
	}

	var recs []string
	var hosts []string
	for _, mx := range mxs {
		host := strings.TrimSuffix(strings.TrimSpace(mx.Host), ".")
		if host == "" {
			continue
		}
		recs = append(recs, fmt.Sprintf("%d %s", mx.Pref, host))
		hosts = append(hosts, host)
	}
	if len(hosts) == 0 {
		return CheckResult{
			Name:   "MX",
			Status: StatusWarn,
			Detail: "Null MX record (RFC 7505) detected; domain does not accept mail.",
		}, nil
	}
	return CheckResult{
		Name:    "MX",
		Status:  StatusPass,
		Records: recs,
		Detail:  fmt.Sprintf("Found %d MX record(s).", len(hosts)),
	}, hosts
}

func checkSPF(ctx context.Context, res Resolver, to time.Duration, domain string) CheckResult {
	lctx, cancel := context.WithTimeout(ctx, to)
	defer cancel()

	txts, err := res.LookupTXT(lctx, domain)
	if err != nil {
		return CheckResult{
			Name:   "SPF",
			Status: StatusMissing,
			Detail: "No TXT/SPF record found.",
			Hint:   fmt.Sprintf("Add a TXT record on %s such as: v=spf1 mx -all", domain),
		}
	}

	var spfs []string
	for _, txt := range txts {
		low := strings.ToLower(strings.TrimSpace(txt))
		if low == "v=spf1" || strings.HasPrefix(low, "v=spf1 ") {
			spfs = append(spfs, txt)
		}
	}
	if len(spfs) == 0 {
		return CheckResult{
			Name:   "SPF",
			Status: StatusMissing,
			Detail: "No v=spf1 TXT record found.",
			Hint:   fmt.Sprintf("Add a TXT record on %s such as: v=spf1 mx -all", domain),
		}
	}
	if len(spfs) > 1 {
		return CheckResult{
			Name:    "SPF",
			Status:  StatusWarn,
			Records: spfs,
			Detail:  "Multiple SPF records detected (causes SPF PermError).",
			Hint:    "Consolidate into a single v=spf1 TXT record.",
		}
	}

	rec := strings.ToLower(spfs[0])
	if strings.Contains(rec, "+all") {
		return CheckResult{
			Name:    "SPF",
			Status:  StatusWarn,
			Records: spfs,
			Detail:  "SPF uses permissive '+all' allowing any host to send mail.",
			Hint:    "Replace '+all' with '~all' or '-all'.",
		}
	}
	if strings.Contains(rec, "?all") {
		return CheckResult{
			Name:    "SPF",
			Status:  StatusWarn,
			Records: spfs,
			Detail:  "SPF uses neutral '?all' policy.",
			Hint:    "Tighten to '~all' (softfail) or '-all' (hardfail).",
		}
	}
	if !strings.Contains(rec, "-all") && !strings.Contains(rec, "~all") && !strings.Contains(rec, "redirect=") {
		return CheckResult{
			Name:    "SPF",
			Status:  StatusWarn,
			Records: spfs,
			Detail:  "SPF record does not end with an explicit '-all' or '~all' mechanism.",
			Hint:    "Add '-all' or '~all' to specify how unauthorized senders are handled.",
		}
	}
	return CheckResult{
		Name:    "SPF",
		Status:  StatusPass,
		Records: spfs,
		Detail:  "Valid SPF policy found.",
	}
}

func checkDMARC(ctx context.Context, res Resolver, to time.Duration, domain string) CheckResult {
	lctx, cancel := context.WithTimeout(ctx, to)
	defer cancel()

	qname := "_dmarc." + domain
	txts, err := res.LookupTXT(lctx, qname)
	if err != nil {
		return CheckResult{
			Name:   "DMARC",
			Status: StatusMissing,
			Detail: fmt.Sprintf("No DMARC record at %s.", qname),
			Hint:   fmt.Sprintf("Publish TXT %s: v=DMARC1; p=quarantine; rua=mailto:dmarc@%s", qname, domain),
		}
	}

	var recs []string
	for _, txt := range txts {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(txt)), "v=dmarc1") {
			recs = append(recs, txt)
		}
	}
	if len(recs) == 0 {
		return CheckResult{
			Name:   "DMARC",
			Status: StatusMissing,
			Detail: fmt.Sprintf("No v=DMARC1 record found at %s.", qname),
			Hint:   fmt.Sprintf("Publish TXT %s: v=DMARC1; p=quarantine; rua=mailto:dmarc@%s", qname, domain),
		}
	}
	if len(recs) > 1 {
		return CheckResult{
			Name:    "DMARC",
			Status:  StatusWarn,
			Records: recs,
			Detail:  "Multiple DMARC records found.",
			Hint:    "Keep only a single v=DMARC1 TXT record at _dmarc.",
		}
	}

	dmarcPolicy := ""
	for part := range strings.SplitSeq(recs[0], ";") {
		kv := strings.SplitN(strings.TrimSpace(part), "=", 2)
		if len(kv) == 2 && strings.EqualFold(strings.TrimSpace(kv[0]), "p") {
			dmarcPolicy = strings.ToLower(strings.TrimSpace(kv[1]))
			break
		}
	}
	if dmarcPolicy == "reject" || dmarcPolicy == "quarantine" {
		return CheckResult{
			Name:    "DMARC",
			Status:  StatusPass,
			Records: recs,
			Detail:  "Enforcing DMARC policy configured.",
		}
	}
	return CheckResult{
		Name:    "DMARC",
		Status:  StatusWarn,
		Records: recs,
		Detail:  "DMARC is in monitoring-only mode (p=none).",
		Hint:    "Once alignment is verified, upgrade policy to p=quarantine or p=reject.",
	}
}

func checkMTASTS(ctx context.Context, res Resolver, to time.Duration, domain string) CheckResult {
	lctx, cancel := context.WithTimeout(ctx, to)
	defer cancel()

	qname := "_mta-sts." + domain
	txts, err := res.LookupTXT(lctx, qname)
	if err != nil {
		return CheckResult{
			Name:   "MTA-STS",
			Status: StatusMissing,
			Detail: fmt.Sprintf("No MTA-STS record at %s.", qname),
			Hint:   fmt.Sprintf("Publish TXT %s: v=STSv1; id=20260101 and host https://mta-sts.%s/.well-known/mta-sts.txt", qname, domain),
		}
	}

	var recs []string
	for _, txt := range txts {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(txt)), "v=stsv1") {
			recs = append(recs, txt)
		}
	}
	if len(recs) == 0 {
		return CheckResult{
			Name:   "MTA-STS",
			Status: StatusMissing,
			Detail: fmt.Sprintf("No v=STSv1 record found at %s.", qname),
			Hint:   fmt.Sprintf("Publish TXT %s: v=STSv1; id=20260101 and host https://mta-sts.%s/.well-known/mta-sts.txt", qname, domain),
		}
	}
	if !strings.Contains(strings.ToLower(recs[0]), "id=") {
		return CheckResult{
			Name:    "MTA-STS",
			Status:  StatusWarn,
			Records: recs,
			Detail:  "MTA-STS record is missing an id= field.",
			Hint:    "Include a unique alphanumeric id=<timestamp> field in the _mta-sts TXT record.",
		}
	}
	return CheckResult{
		Name:    "MTA-STS",
		Status:  StatusPass,
		Records: recs,
		Detail:  "MTA-STS DNS record found.",
	}
}

func checkTLSRPT(ctx context.Context, res Resolver, to time.Duration, domain string) CheckResult {
	lctx, cancel := context.WithTimeout(ctx, to)
	defer cancel()

	qname := "_smtp._tls." + domain
	txts, err := res.LookupTXT(lctx, qname)
	if err != nil {
		return CheckResult{
			Name:   "TLS-RPT",
			Status: StatusMissing,
			Detail: fmt.Sprintf("No SMTP TLS-RPT record at %s.", qname),
			Hint:   fmt.Sprintf("Publish TXT %s: v=TLSRPTv1; rua=mailto:tlsrpt@%s", qname, domain),
		}
	}

	var recs []string
	for _, txt := range txts {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(txt)), "v=tlsrptv1") {
			recs = append(recs, txt)
		}
	}
	if len(recs) == 0 {
		return CheckResult{
			Name:   "TLS-RPT",
			Status: StatusMissing,
			Detail: fmt.Sprintf("No v=TLSRPTv1 record found at %s.", qname),
			Hint:   fmt.Sprintf("Publish TXT %s: v=TLSRPTv1; rua=mailto:tlsrpt@%s", qname, domain),
		}
	}
	if !strings.Contains(strings.ToLower(recs[0]), "rua=") {
		return CheckResult{
			Name:    "TLS-RPT",
			Status:  StatusWarn,
			Records: recs,
			Detail:  "TLS-RPT record is missing a reporting URI (rua=).",
			Hint:    fmt.Sprintf("Add rua=mailto:tlsrpt@%s to receive TLS failure reports.", domain),
		}
	}
	return CheckResult{
		Name:    "TLS-RPT",
		Status:  StatusPass,
		Records: recs,
		Detail:  "SMTP TLS-RPT reporting record found.",
	}
}

func checkDANE(ctx context.Context, res Resolver, to time.Duration, mxHosts []string) CheckResult {
	if len(mxHosts) == 0 {
		return CheckResult{
			Name:   "DANE/TLSA",
			Status: StatusMissing,
			Detail: "Cannot check DANE/TLSA without MX records.",
			Hint:   "Configure MX records first, then publish _25._tcp.<mx> TLSA records on DNSSEC-signed zones.",
		}
	}

	limit := min(len(mxHosts), 3)

	var foundRecords []string
	checkedCount := 0
	passedHosts := 0
	for _, host := range mxHosts[:limit] {
		checkedCount++
		qname := "_25._tcp." + host
		lctx, cancel := context.WithTimeout(ctx, to)
		recs, err := res.LookupTLSA(lctx, qname)
		cancel()
		if err == nil && len(recs) > 0 {
			passedHosts++
			for _, rec := range recs {
				foundRecords = append(foundRecords, qname+": "+rec)
			}
		}
	}

	if passedHosts == 0 {
		return CheckResult{
			Name:   "DANE/TLSA",
			Status: StatusMissing,
			Detail: fmt.Sprintf("No TLSA records found for _25._tcp.%s.", mxHosts[0]),
			Hint:   fmt.Sprintf("Enable DNSSEC and publish a 3 1 1 TLSA record at _25._tcp.%s for DANE SMTP TLS.", mxHosts[0]),
		}
	}
	if passedHosts < checkedCount {
		return CheckResult{
			Name:    "DANE/TLSA",
			Status:  StatusWarn,
			Records: foundRecords,
			Detail:  fmt.Sprintf("TLSA records found on %d of %d checked MX host(s).", passedHosts, checkedCount),
			Hint:    "Publish _25._tcp.<mx> TLSA records for all MX hosts.",
		}
	}
	return CheckResult{
		Name:    "DANE/TLSA",
		Status:  StatusPass,
		Records: foundRecords,
		Detail:  fmt.Sprintf("DANE/TLSA records found for all %d checked MX host(s).", passedHosts),
	}
}

func firstSystemNameserver() string {
	f, err := os.Open("/etc/resolv.conf")
	if err != nil {
		return ""
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if strings.HasPrefix(line, "#") || !strings.HasPrefix(line, "nameserver") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 {
			ip := net.ParseIP(fields[1])
			if ip != nil {
				return net.JoinHostPort(ip.String(), "53")
			}
		}
	}
	return ""
}

// queryTLSA performs a minimal RFC 1035 UDP DNS query for QTYPE=52 (TLSA) using Go stdlib net.
func queryTLSA(ctx context.Context, serverAddr, qname string) ([]string, error) {
	qname = strings.TrimSuffix(strings.TrimSpace(qname), ".")
	if qname == "" {
		return nil, errors.New("empty qname")
	}

	var idBytes [2]byte
	_, _ = rand.Read(idBytes[:])
	txID := binary.BigEndian.Uint16(idBytes[:])

	var header [12]byte
	binary.BigEndian.PutUint16(header[0:2], txID)
	binary.BigEndian.PutUint16(header[2:4], 0x0100) // Standard query, Recursion Desired
	binary.BigEndian.PutUint16(header[4:6], 1)      // QDCOUNT=1

	pkt := make([]byte, 0, 12+len(qname)+6)
	pkt = append(pkt, header[:]...)

	for label := range strings.SplitSeq(qname, ".") {
		if label == "" || len(label) > 63 {
			return nil, fmt.Errorf("invalid DNS label in %q", qname)
		}
		pkt = append(pkt, byte(len(label))) //nolint:gosec // length validated <= 63 above
		pkt = append(pkt, label...)
	}
	pkt = append(pkt, 0) // root terminator
	pkt = binary.BigEndian.AppendUint16(pkt, dnsTypeTLSA)
	pkt = binary.BigEndian.AppendUint16(pkt, dnsClassIN)

	var d net.Dialer
	conn, err := d.DialContext(ctx, "udp", serverAddr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	if _, err := conn.Write(pkt); err != nil {
		return nil, err
	}

	resp := make([]byte, 4096)
	n, err := conn.Read(resp)
	if err != nil {
		return nil, err
	}
	resp = resp[:n]
	return parseTLSAResponse(resp, txID)
}

func skipDNSName(msg []byte, off int) (int, error) {
	for {
		if off >= len(msg) {
			return 0, errors.New("truncated DNS name")
		}
		l := int(msg[off])
		if l == 0 {
			return off + 1, nil
		}
		if l&0xC0 == 0xC0 {
			if off+2 > len(msg) {
				return 0, errors.New("truncated DNS compression pointer")
			}
			return off + 2, nil
		}
		off += 1 + l
	}
}

func parseTLSAResponse(msg []byte, expectedID uint16) ([]string, error) {
	if len(msg) < 12 {
		return nil, errors.New("short DNS response")
	}
	if binary.BigEndian.Uint16(msg[0:2]) != expectedID {
		return nil, errors.New("DNS txID mismatch")
	}
	if msg[2]&0x80 == 0 {
		return nil, errors.New("DNS packet is not a response")
	}
	rcode := msg[3] & 0x0F
	if rcode != 0 {
		return nil, nil
	}
	qdCount := int(binary.BigEndian.Uint16(msg[4:6]))
	anCount := int(binary.BigEndian.Uint16(msg[6:8]))

	off := 12
	for range qdCount {
		var err error
		off, err = skipDNSName(msg, off)
		if err != nil || off+4 > len(msg) {
			return nil, errors.New("malformed DNS question")
		}
		off += 4
	}

	var out []string
	for range anCount {
		nextOff, skipErr := skipDNSName(msg, off)
		if skipErr != nil || nextOff+10 > len(msg) {
			break
		}
		off = nextOff
		rrType := binary.BigEndian.Uint16(msg[off : off+2])
		rdLen := int(binary.BigEndian.Uint16(msg[off+8 : off+10]))
		off += 10
		if off+rdLen > len(msg) {
			break
		}
		rdata := msg[off : off+rdLen]
		off += rdLen
		if rrType == dnsTypeTLSA && len(rdata) >= 4 {
			out = append(out, fmt.Sprintf("%d %d %d %x", rdata[0], rdata[1], rdata[2], rdata[3:]))
		}
	}
	return out, nil //nolint:nilerr // return any TLSA records parsed before a truncated trailing record
}
