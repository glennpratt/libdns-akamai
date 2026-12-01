package akamai

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/akamai/AkamaiOPEN-edgegrid-golang/v15/pkg/dns"
	"github.com/libdns/libdns"
)

// defaultTTL is used when a record is written with a zero TTL. Edge DNS
// requires every record set to carry a TTL.
const defaultTTL = 300

// maxTXTChunk is the largest character-string allowed in a TXT record
// (RFC 1035 §3.3.14).
const maxTXTChunk = 255

// rrsetKey identifies an Edge DNS record set: Edge DNS stores records as
// one record set per (owner name, type), each with a single TTL.
type rrsetKey struct {
	fqdn  string // fully qualified, no trailing dot (Edge DNS form)
	rtype string
}

// apiZone converts a libdns zone ("example.com.") to the Edge DNS form
// ("example.com").
func apiZone(zone string) string {
	return strings.TrimSuffix(zone, ".")
}

// apiName converts a libdns relative name to the Edge DNS owner name, which is
// fully qualified without a trailing dot.
func apiName(name, zone string) string {
	return strings.TrimSuffix(libdns.AbsoluteName(name, zone), ".")
}

// ttlSeconds converts a libdns TTL to Edge DNS seconds, applying defaultTTL to
// zero or negative values.
func ttlSeconds(ttl time.Duration) int {
	s := int(ttl / time.Second)
	if s <= 0 {
		return defaultTTL
	}
	return s
}

// fromRecordSet converts one Edge DNS record set into libdns records, one per
// rdata entry.
func fromRecordSet(zone string, rs dns.RecordSet) []libdns.Record {
	name := libdns.RelativeName(rs.Name, zone)
	ttl := time.Duration(rs.TTL) * time.Second
	out := make([]libdns.Record, 0, len(rs.Rdata))
	for _, rdata := range rs.Rdata {
		out = append(out, parseRR(libdns.RR{
			Name: name,
			TTL:  ttl,
			Type: strings.ToUpper(rs.Type),
			Data: fromRdata(rs.Type, rdata),
		}))
	}
	return out
}

// parseRR returns the typed libdns struct for rr where libdns supports the
// type, otherwise rr itself (with Error set if parsing failed).
func parseRR(rr libdns.RR) libdns.Record {
	rec, _ := rr.Parse() // Parse never returns an error; failures land in rr.Error.
	return rec
}

// canonical returns the record in the form this package uses for comparisons:
// parsed into its typed form and back, with domain-name targets made absolute.
// Values read from Edge DNS go through the same function, so a record
// compares equal whether or not the caller wrote its target with a
// trailing dot.
func canonical(rec libdns.Record) libdns.RR {
	rr := rec.RR()
	rr.Type = strings.ToUpper(rr.Type)
	rr.Data = canonicalData(rr.Type, rr.Data)
	return parseRR(rr).RR()
}

func canonicalData(rtype, data string) string {
	switch rtype {
	case "CNAME", "NS", "PTR", "DNAME":
		return absTarget(strings.TrimSpace(data))
	case "MX":
		if f := strings.Fields(data); len(f) == 2 {
			return f[0] + " " + absTarget(f[1])
		}
	case "SRV":
		if f := strings.Fields(data); len(f) == 4 {
			return strings.Join(f[:3], " ") + " " + absTarget(f[3])
		}
	}
	return data
}

// absTarget makes a domain-name target absolute. Edge DNS treats targets
// without a trailing dot as fully qualified, as did external-dns' former
// in-tree Akamai provider.
func absTarget(s string) string {
	if s == "" || strings.HasSuffix(s, ".") {
		return s
	}
	return s + "."
}

// fromRdata converts one Edge DNS rdata string to libdns RR.Data form.
func fromRdata(rtype, rdata string) string {
	switch strings.ToUpper(rtype) {
	case "TXT", "SPF":
		return decodeTXT(rdata)
	}
	return canonicalData(strings.ToUpper(rtype), rdata)
}

// toRdata converts libdns RR.Data (already canonical) to the Edge DNS rdata
// form.
func toRdata(rtype, data string) string {
	switch rtype {
	case "TXT", "SPF":
		return encodeTXT(data)
	case "CNAME":
		// The former in-tree provider and the PixiBixi webhook both strip
		// the trailing dot for CNAME and SRV targets before writing.
		return strings.TrimSuffix(data, ".")
	case "SRV":
		if f := strings.Fields(data); len(f) == 4 {
			return strings.Join(f[:3], " ") + " " + strings.TrimSuffix(f[3], ".")
		}
	}
	return data
}

// encodeTXT renders arbitrary text as one or more quoted character-strings,
// split at 255 bytes, with '"' and '\' escaped.
func encodeTXT(text string) string {
	if text == "" {
		return `""`
	}
	var chunks []string
	for len(text) > 0 {
		n := min(len(text), maxTXTChunk)
		chunks = append(chunks, quoteTXT(text[:n]))
		text = text[n:]
	}
	return strings.Join(chunks, " ")
}

func quoteTXT(s string) string {
	var b strings.Builder
	b.Grow(len(s) + 2)
	b.WriteByte('"')
	for i := 0; i < len(s); i++ {
		switch c := s[i]; c {
		case '"', '\\':
			b.WriteByte('\\')
			b.WriteByte(c)
		default:
			b.WriteByte(c)
		}
	}
	b.WriteByte('"')
	return b.String()
}

// decodeTXT parses TXT rdata in zone-file presentation form (one or more
// quoted character-strings, or a single unquoted token) and returns the
// concatenated, unescaped text. Input that is not well-formed is returned
// with only surrounding whitespace removed.
func decodeTXT(rdata string) string {
	s := strings.TrimSpace(rdata)
	if !strings.HasPrefix(s, `"`) {
		return s
	}
	var b strings.Builder
	i := 0
	for i < len(s) {
		for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
			i++
		}
		if i == len(s) {
			break
		}
		if s[i] != '"' {
			return s // not a sequence of quoted strings
		}
		i++
		closed := false
		for i < len(s) {
			c := s[i]
			if c == '"' {
				i++
				closed = true
				break
			}
			if c == '\\' && i+1 < len(s) {
				if i+3 < len(s) && isDigit(s[i+1]) && isDigit(s[i+2]) && isDigit(s[i+3]) {
					v, _ := strconv.Atoi(s[i+1 : i+4])
					if v <= 255 {
						b.WriteByte(byte(v))
						i += 4
						continue
					}
				}
				b.WriteByte(s[i+1])
				i += 2
				continue
			}
			b.WriteByte(c)
			i++
		}
		if !closed {
			return s
		}
	}
	return b.String()
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

// recordSetFor builds the Edge DNS record set body from libdns records that
// all share the same owner name and type.
func recordSetFor(key rrsetKey, ttl int, recs []libdns.RR) (*dns.RecordBody, error) {
	if len(recs) == 0 {
		return nil, fmt.Errorf("no records for %s %s", key.fqdn, key.rtype)
	}
	rdata := make([]string, 0, len(recs))
	seen := make(map[string]bool, len(recs))
	for _, rr := range recs {
		d := toRdata(key.rtype, rr.Data)
		if seen[d] {
			continue
		}
		seen[d] = true
		rdata = append(rdata, d)
	}
	return &dns.RecordBody{
		Name:       key.fqdn,
		RecordType: key.rtype,
		TTL:        &ttl,
		Target:     rdata,
	}, nil
}
