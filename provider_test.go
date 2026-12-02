package akamai

import (
	"context"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/glennpratt/libdns-akamai/internal/fakeedgedns"
	"github.com/libdns/libdns"
)

const zone = "example.com."

func newTestProvider(t *testing.T) (*Provider, *fakeedgedns.Server) {
	t.Helper()
	srv := fakeedgedns.New("example.com")
	t.Cleanup(srv.Close)
	return &Provider{
		Host:         srv.Host(),
		ClientToken:  "akab-client-token",
		ClientSecret: "client-secret",
		AccessToken:  "akab-access-token",
		HTTPClient:   srv.Client(),
	}, srv
}

func TestTXTRoundTrip(t *testing.T) {
	long := strings.Repeat("a", 300)
	cases := map[string]string{
		"simple":    "hello world",
		"quotes":    `heritage=external-dns,external-dns/owner="default"`,
		"backslash": `a\b`,
		"empty":     "",
		"long":      long,
	}
	for name, text := range cases {
		t.Run(name, func(t *testing.T) {
			enc := encodeTXT(text)
			if got := decodeTXT(enc); got != text {
				t.Fatalf("round trip: encoded %q, decoded %q, want %q", enc, got, text)
			}
		})
	}
	if enc := encodeTXT(long); enc != `"`+strings.Repeat("a", 255)+`" "`+strings.Repeat("a", 45)+`"` {
		t.Fatalf("long TXT not split at 255 bytes: %q", enc)
	}
	if got := decodeTXT(`"v=spf1 " "-all"`); got != "v=spf1 -all" {
		t.Fatalf("multi-string TXT: got %q", got)
	}
	if got := decodeTXT(`"caf\195\169"`); got != "café" {
		t.Fatalf("decimal escapes: got %q", got)
	}
}

func TestGetRecordsConvertsEdgeDNSForms(t *testing.T) {
	p, srv := newTestProvider(t)
	srv.Put("example.com", "www.example.com", "CNAME", 300, "origin.example.net")
	srv.Put("example.com", "example.com", "MX", 300, "10 mail.example.com")
	srv.Put("example.com", "_sip._tcp.example.com", "SRV", 300, "10 5 5060 sip.example.com")
	srv.Put("example.com", "txt.example.com", "TXT", 60, `"part one " "part two"`)
	srv.Put("example.com", "v6.example.com", "AAAA", 60, "2001:0db8:0000:0000:0000:0000:0000:0001")

	recs, err := p.GetRecords(context.Background(), zone)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]libdns.Record{
		"www/CNAME":     libdns.CNAME{Name: "www", TTL: 300 * time.Second, Target: "origin.example.net."},
		"@/MX":          libdns.MX{Name: "@", TTL: 300 * time.Second, Preference: 10, Target: "mail.example.com."},
		"_sip._tcp/SRV": libdns.SRV{Service: "sip", Transport: "tcp", Name: "@", TTL: 300 * time.Second, Priority: 10, Weight: 5, Port: 5060, Target: "sip.example.com."},
		"txt/TXT":       libdns.TXT{Name: "txt", TTL: 60 * time.Second, Text: "part one part two"},
		"v6/AAAA":       libdns.Address{Name: "v6", TTL: 60 * time.Second, IP: netip.MustParseAddr("2001:db8::1")},
	}
	got := map[string]libdns.Record{}
	for _, r := range recs {
		rr := r.RR()
		got[rr.Name+"/"+rr.Type] = r
	}
	for k, w := range want {
		g, ok := got[k]
		if !ok {
			t.Errorf("missing %s", k)
			continue
		}
		if g.RR() != w.RR() {
			t.Errorf("%s: got %+v, want %+v", k, g.RR(), w.RR())
		}
	}
	if _, ok := got["@/SOA"]; !ok {
		t.Error("expected SOA at apex to be returned")
	}
}

func TestWritesUseEdgeDNSForms(t *testing.T) {
	p, srv := newTestProvider(t)
	ctx := context.Background()
	_, err := p.SetRecords(ctx, zone, []libdns.Record{
		libdns.CNAME{Name: "www", TTL: 120 * time.Second, Target: "origin.example.net."},
		libdns.TXT{Name: "_owner", Text: `heritage=external-dns,external-dns/owner="default"`},
		libdns.SRV{Service: "sip", Transport: "tcp", Name: "@", TTL: time.Minute, Priority: 1, Weight: 2, Port: 3, Target: "sip.example.com."},
	})
	if err != nil {
		t.Fatal(err)
	}
	if ttl, rdata, _ := srv.Get("example.com", "www.example.com", "CNAME"); ttl != 120 || !slices.Equal(rdata, []string{"origin.example.net"}) {
		t.Errorf("CNAME stored as ttl=%d rdata=%q", ttl, rdata)
	}
	if ttl, rdata, _ := srv.Get("example.com", "_owner.example.com", "TXT"); ttl != defaultTTL || !slices.Equal(rdata, []string{`"heritage=external-dns,external-dns/owner=\"default\""`}) {
		t.Errorf("TXT stored as ttl=%d rdata=%q", ttl, rdata)
	}
	if _, rdata, _ := srv.Get("example.com", "_sip._tcp.example.com", "SRV"); !slices.Equal(rdata, []string{"1 2 3 sip.example.com"}) {
		t.Errorf("SRV stored as %q", rdata)
	}
}

func TestAppendKeepsExistingTTLAndSkipsDuplicates(t *testing.T) {
	p, srv := newTestProvider(t)
	srv.Put("example.com", "a.example.com", "A", 900, "192.0.2.1")

	added, err := p.AppendRecords(context.Background(), zone, []libdns.Record{
		libdns.Address{Name: "a", TTL: time.Minute, IP: netip.MustParseAddr("192.0.2.1")},
		libdns.Address{Name: "a", TTL: time.Minute, IP: netip.MustParseAddr("192.0.2.2")},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(added) != 1 || added[0].RR().Data != "192.0.2.2" || added[0].RR().TTL != 900*time.Second {
		t.Fatalf("added = %+v", added)
	}
	ttl, rdata, _ := srv.Get("example.com", "a.example.com", "A")
	if ttl != 900 || !slices.Equal(rdata, []string{"192.0.2.1", "192.0.2.2"}) {
		t.Fatalf("stored ttl=%d rdata=%q", ttl, rdata)
	}
}

func TestDeletePartialAndWildcard(t *testing.T) {
	p, srv := newTestProvider(t)
	ctx := context.Background()
	srv.Put("example.com", "a.example.com", "A", 300, "192.0.2.1", "192.0.2.2")
	srv.Put("example.com", "a.example.com", "TXT", 300, `"x"`)
	srv.Put("example.com", "c.example.com", "CNAME", 300, "target.example.net")

	// Exact match removes one value and keeps the record set.
	del, err := p.DeleteRecords(ctx, zone, []libdns.Record{libdns.Address{Name: "a", TTL: 300 * time.Second, IP: netip.MustParseAddr("192.0.2.1")}})
	if err != nil || len(del) != 1 {
		t.Fatalf("delete one: %v %+v", err, del)
	}
	if _, rdata, _ := srv.Get("example.com", "a.example.com", "A"); !slices.Equal(rdata, []string{"192.0.2.2"}) {
		t.Fatalf("after partial delete: %q", rdata)
	}

	// Wrong TTL does not match.
	del, err = p.DeleteRecords(ctx, zone, []libdns.Record{libdns.Address{Name: "a", TTL: time.Second, IP: netip.MustParseAddr("192.0.2.2")}})
	if err != nil || len(del) != 0 {
		t.Fatalf("ttl mismatch: %v %+v", err, del)
	}

	// Target without trailing dot matches the stored target.
	del, err = p.DeleteRecords(ctx, zone, []libdns.Record{libdns.RR{Name: "c", Type: "CNAME", Data: "target.example.net"}})
	if err != nil || len(del) != 1 {
		t.Fatalf("cname delete: %v %+v", err, del)
	}

	// Name-only delete removes every type at that name.
	del, err = p.DeleteRecords(ctx, zone, []libdns.Record{libdns.RR{Name: "a"}})
	if err != nil || len(del) != 2 {
		t.Fatalf("wildcard delete: %v %+v", err, del)
	}
	for _, typ := range []string{"A", "TXT"} {
		if _, _, ok := srv.Get("example.com", "a.example.com", typ); ok {
			t.Errorf("%s record set still exists", typ)
		}
	}
}

func TestSetSkipsUnchangedRecordSet(t *testing.T) {
	p, srv := newTestProvider(t)
	srv.Put("example.com", "a.example.com", "A", 300, "192.0.2.1")
	_, err := p.SetRecords(context.Background(), zone, []libdns.Record{
		libdns.Address{Name: "a", TTL: 300 * time.Second, IP: netip.MustParseAddr("192.0.2.1")},
	})
	if err != nil {
		t.Fatal(err)
	}
	if n := srv.Requests["PUT record"] + srv.Requests["POST record"]; n != 0 {
		t.Fatalf("expected no writes, got %d", n)
	}
}

func TestRecordSetPaging(t *testing.T) {
	p, srv := newTestProvider(t)
	for i := range 1200 {
		srv.Put("example.com", "h"+strconv.Itoa(i)+".example.com", "A", 300, "192.0.2.1")
	}
	recs, err := p.GetRecords(context.Background(), zone)
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 1200+1+2 { // + SOA + 2 NS
		t.Fatalf("got %d records", len(recs))
	}
	if srv.Requests["GET recordsets"] != 3 {
		t.Fatalf("expected 3 pages, got %d requests", srv.Requests["GET recordsets"])
	}
}

func TestCredentialsRequired(t *testing.T) {
	t.Setenv("AKAMAI_HOST", "")
	t.Setenv("AKAMAI_CLIENT_TOKEN", "")
	t.Setenv("AKAMAI_CLIENT_SECRET", "")
	t.Setenv("AKAMAI_ACCESS_TOKEN", "")
	p := &Provider{}
	if _, err := p.GetRecords(context.Background(), zone); err == nil {
		t.Fatal("expected an error with no credentials")
	}
	p = &Provider{Host: "akab-x.luna.akamaiapis.net"}
	if _, err := p.GetRecords(context.Background(), zone); err == nil {
		t.Fatal("expected an error with partial credentials")
	}
}

func TestConcurrentAppendsToSameRecordSet(t *testing.T) {
	p, srv := newTestProvider(t)
	const n = 20
	errs := make(chan error, n)
	for i := range n {
		go func() {
			_, err := p.AppendRecords(context.Background(), zone, []libdns.Record{
				libdns.Address{Name: "multi", TTL: time.Minute, IP: netip.AddrFrom4([4]byte{192, 0, 2, byte(i + 1)})},
			})
			errs <- err
		}()
	}
	for range n {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	if _, rdata, _ := srv.Get("example.com", "multi.example.com", "A"); len(rdata) != n {
		t.Fatalf("expected %d values after concurrent appends, got %d: %q", n, len(rdata), rdata)
	}
}
