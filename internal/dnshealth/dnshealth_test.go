package dnshealth

import (
	"context"
	"errors"
	"net"
	"testing"
)

type fakeResolver struct {
	mx   map[string][]*net.MX
	txt  map[string][]string
	tlsa map[string][]string
}

func (f *fakeResolver) LookupMX(_ context.Context, name string) ([]*net.MX, error) {
	if recs, ok := f.mx[name]; ok {
		return recs, nil
	}
	return nil, errors.New("not found")
}

func (f *fakeResolver) LookupTXT(_ context.Context, name string) ([]string, error) {
	if recs, ok := f.txt[name]; ok {
		return recs, nil
	}
	return nil, errors.New("not found")
}

func (f *fakeResolver) LookupTLSA(_ context.Context, name string) ([]string, error) {
	if recs, ok := f.tlsa[name]; ok {
		return recs, nil
	}
	return nil, errors.New("not found")
}

func TestChecker_AllPass(t *testing.T) {
	c := &Checker{
		Resolver: &fakeResolver{
			mx: map[string][]*net.MX{
				"example.com": {{Host: "mail.example.com.", Pref: 10}},
			},
			txt: map[string][]string{
				"example.com":            {"v=spf1 mx -all"},
				"_dmarc.example.com":     {"v=DMARC1; p=reject; rua=mailto:dmarc@example.com"},
				"_mta-sts.example.com":   {"v=STSv1; id=20261130"},
				"_smtp._tls.example.com": {"v=TLSRPTv1; rua=mailto:tls@example.com"},
			},
			tlsa: map[string][]string{
				"_25._tcp.mail.example.com": {"3 1 1 aabbccdd"},
			},
		},
	}

	rep := c.Check(context.Background(), "example.com")
	if rep.Domain != "example.com" || len(rep.Checks) != 6 {
		t.Fatalf("unexpected report: %+v", rep)
	}
	for _, chk := range rep.Checks {
		if chk.Status != StatusPass {
			t.Errorf("check %s status = %q, want %q (detail=%s)", chk.Name, chk.Status, StatusPass, chk.Detail)
		}
	}
}

func TestChecker_WarningsAndMissing(t *testing.T) {
	c := &Checker{
		Resolver: &fakeResolver{
			mx: map[string][]*net.MX{
				"weak.example": {{Host: "mx1.weak.example.", Pref: 10}},
			},
			txt: map[string][]string{
				"weak.example":        {"v=spf1 +all"},
				"_dmarc.weak.example": {"v=DMARC1; p=none; sp=reject"},
			},
			tlsa: map[string][]string{},
		},
	}

	rep := c.Check(context.Background(), "weak.example")
	statuses := make(map[string]string)
	for _, chk := range rep.Checks {
		statuses[chk.Name] = chk.Status
	}

	want := map[string]string{
		"MX":        StatusPass,
		"SPF":       StatusWarn,
		"DMARC":     StatusWarn,
		"MTA-STS":   StatusMissing,
		"TLS-RPT":   StatusMissing,
		"DANE/TLSA": StatusMissing,
	}
	for k, w := range want {
		if statuses[k] != w {
			t.Errorf("check %s = %q, want %q", k, statuses[k], w)
		}
	}
}
