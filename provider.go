// Package akamai implements a DNS record management client compatible with
// the libdns interfaces for Akamai Edge DNS, using Akamai's official
// AkamaiOPEN-edgegrid-golang client.
//
// # Record model
//
// Edge DNS stores records as record sets: one set per (owner name, type)
// with a single TTL and a list of rdata values. This package maps each rdata
// value to one libdns record, and maps writes back onto whole record sets.
//
// # Atomicity
//
// Each libdns call may make one Edge DNS API request per record set it
// touches, so calls that span several record sets are not atomic: if an
// error is returned, some record sets may already have been changed.
// Within a process, writes to the same zone are serialized so that the
// read-modify-write of a record set is not lost to a concurrent call.
// Writers in other processes are not coordinated.
//
// # TTLs
//
// Because a record set has one TTL, AppendRecords into an existing record
// set keeps that set's TTL (it never changes existing records), and the
// returned records report the TTL actually in effect. SetRecords uses the
// TTL of the first input record of each record set. A zero TTL is written
// as 300 seconds.
//
// # DNSSEC
//
// GetRecords returns whatever record sets Edge DNS lists for the zone,
// including SOA and NS at the apex. DNSSEC records are not written by this
// package.
package akamai

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/akamai/AkamaiOPEN-edgegrid-golang/v15/pkg/dns"
	"github.com/akamai/AkamaiOPEN-edgegrid-golang/v15/pkg/edgegrid"
	"github.com/akamai/AkamaiOPEN-edgegrid-golang/v15/pkg/session"
	"github.com/libdns/libdns"
)

// Provider facilitates DNS record manipulation with Akamai Edge DNS.
//
// Credentials are EdgeGrid API client credentials. Set Host, ClientToken,
// ClientSecret and AccessToken directly, or leave them empty to load them
// from the AKAMAI_HOST, AKAMAI_CLIENT_TOKEN, AKAMAI_CLIENT_SECRET and
// AKAMAI_ACCESS_TOKEN environment variables (AKAMAI_{SECTION}_* when
// EdgercSection is set), falling back to an .edgerc file at EdgercPath.
type Provider struct {
	// Host is the EdgeGrid API hostname, e.g.
	// "akab-xxxxxxxxxxxxxxxx-xxxxxxxxxxxxxxxx.luna.akamaiapis.net".
	Host string `json:"host,omitempty"`
	// ClientToken is the EdgeGrid API client token.
	ClientToken string `json:"client_token,omitempty"`
	// ClientSecret is the EdgeGrid API client secret.
	ClientSecret string `json:"client_secret,omitempty"`
	// AccessToken is the EdgeGrid API access token.
	AccessToken string `json:"access_token,omitempty"`
	// AccountKey optionally selects another account, for API clients
	// with account-switching rights.
	AccountKey string `json:"account_key,omitempty"`

	// EdgercPath is an optional .edgerc file to load credentials from
	// when they are not set above and not in AKAMAI_* environment
	// variables.
	EdgercPath string `json:"edgerc_path,omitempty"`
	// EdgercSection is the .edgerc section, and the AKAMAI_{SECTION}_*
	// environment variable prefix, to load credentials from. Defaults to
	// "default" (plain AKAMAI_* variables).
	EdgercSection string `json:"edgerc_section,omitempty"`

	// ContractIDs optionally limits ListZones to these contracts.
	ContractIDs []string `json:"contract_ids,omitempty"`

	// HTTPClient, if set, is used for API requests instead of the default
	// client. The default client retries failed GET requests a few times;
	// a custom client is used as-is, without retries.
	HTTPClient *http.Client `json:"-"`

	once      sync.Once
	client    dns.DNS
	initErr   error
	zoneLocks sync.Map // apiZone -> *sync.Mutex
}

// Retry settings for GET requests: libdns asks providers to retry briefly
// rather than add long latency.
var retryConfig = session.RetryConfig{
	RetryMax:     3,
	RetryWaitMin: 500 * time.Millisecond,
	RetryWaitMax: 3 * time.Second,
}

func (p *Provider) getClient() (dns.DNS, error) {
	p.once.Do(func() {
		p.client, p.initErr = p.newClient()
	})
	return p.client, p.initErr
}

func (p *Provider) newClient() (dns.DNS, error) {
	cfg, err := p.edgegridConfig()
	if err != nil {
		return nil, err
	}
	opts := []session.Option{session.WithSigner(cfg)}
	if p.HTTPClient != nil {
		opts = append(opts, session.WithClient(p.HTTPClient))
	} else {
		opts = append(opts, session.WithRetries(retryConfig))
	}
	sess, err := session.New(opts...)
	if err != nil {
		return nil, fmt.Errorf("akamai: creating session: %w", err)
	}
	return dns.Client(sess), nil
}

func (p *Provider) edgegridConfig() (*edgegrid.Config, error) {
	if p.Host != "" || p.ClientToken != "" || p.ClientSecret != "" || p.AccessToken != "" {
		cfg := &edgegrid.Config{
			Host:         p.Host,
			ClientToken:  p.ClientToken,
			ClientSecret: p.ClientSecret,
			AccessToken:  p.AccessToken,
			AccountKey:   p.AccountKey,
			MaxBody:      edgegrid.MaxBodySize,
		}
		if err := validateConfig(cfg); err != nil {
			return nil, fmt.Errorf("akamai: invalid credentials in provider config: %w", err)
		}
		return cfg, nil
	}

	opts := []edgegrid.Option{edgegrid.WithEnv(true)}
	if p.EdgercSection != "" {
		opts = append(opts, edgegrid.WithSection(p.EdgercSection))
	}
	if p.EdgercPath != "" {
		opts = append(opts, edgegrid.WithFile(p.EdgercPath))
	}
	cfg, err := edgegrid.New(opts...)
	if err != nil {
		return nil, fmt.Errorf("akamai: loading credentials: %w", err)
	}
	if p.AccountKey != "" {
		cfg.AccountKey = p.AccountKey
	}
	if err := validateConfig(cfg); err != nil {
		return nil, fmt.Errorf("akamai: no usable credentials in provider config, environment or .edgerc: %w", err)
	}
	return cfg, nil
}

// validateConfig checks that all four EdgeGrid credential fields are set.
// edgegrid.Config.Validate only checks the host's format.
func validateConfig(cfg *edgegrid.Config) error {
	var missing []string
	for name, v := range map[string]string{
		"host":          cfg.Host,
		"client_token":  cfg.ClientToken,
		"client_secret": cfg.ClientSecret,
		"access_token":  cfg.AccessToken,
	} {
		if v == "" {
			missing = append(missing, name)
		}
	}
	if len(missing) > 0 {
		slices.Sort(missing)
		return fmt.Errorf("missing %s", strings.Join(missing, ", "))
	}
	return cfg.Validate()
}

func (p *Provider) lockZone(zone string) func() {
	v, _ := p.zoneLocks.LoadOrStore(zone, &sync.Mutex{})
	mu := v.(*sync.Mutex)
	mu.Lock()
	return mu.Unlock
}

// GetRecords lists all the records in the zone.
func (p *Provider) GetRecords(ctx context.Context, zone string) ([]libdns.Record, error) {
	c, err := p.getClient()
	if err != nil {
		return nil, err
	}
	sets, err := p.getRecordSets(ctx, c, zone)
	if err != nil {
		return nil, err
	}
	var out []libdns.Record
	for _, rs := range sets {
		out = append(out, fromRecordSet(zone, rs)...)
	}
	return out, nil
}

const recordSetPageSize = 500

func (p *Provider) getRecordSets(ctx context.Context, c dns.DNS, zone string) ([]dns.RecordSet, error) {
	var all []dns.RecordSet
	for page := 1; ; page++ {
		resp, err := c.GetRecordSets(ctx, dns.GetRecordSetsRequest{
			Zone: apiZone(zone),
			QueryArgs: &dns.RecordSetQueryArgs{
				Page:     page,
				PageSize: recordSetPageSize,
			},
		})
		if err != nil {
			return nil, fmt.Errorf("akamai: listing record sets in %s: %w", zone, err)
		}
		all = append(all, resp.RecordSets...)
		if resp.Metadata.LastPage <= page || len(resp.RecordSets) == 0 {
			return all, nil
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
}

// getRecordSet fetches one record set, returning nil if it does not exist.
func getRecordSet(ctx context.Context, c dns.DNS, zone string, key rrsetKey) (*dns.RecordSet, error) {
	resp, err := c.GetRecord(ctx, dns.GetRecordRequest{
		Zone:       apiZone(zone),
		Name:       key.fqdn,
		RecordType: key.rtype,
	})
	if isNotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("akamai: getting %s %s: %w", key.fqdn, key.rtype, err)
	}
	return &dns.RecordSet{Name: resp.Name, Type: resp.RecordType, TTL: resp.TTL, Rdata: resp.Target}, nil
}

func isNotFound(err error) bool {
	var apiErr *dns.Error
	return errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusNotFound
}

// group splits records into record sets, preserving first-seen order.
func group(zone string, recs []libdns.Record) ([]rrsetKey, map[rrsetKey][]libdns.RR, error) {
	var order []rrsetKey
	groups := make(map[rrsetKey][]libdns.RR)
	for _, rec := range recs {
		rr := canonical(rec)
		if rr.Name == "" {
			return nil, nil, fmt.Errorf("akamai: record has empty name (use \"@\" for the zone apex)")
		}
		if rr.Type == "" {
			return nil, nil, fmt.Errorf("akamai: record %q has empty type", rr.Name)
		}
		key := rrsetKey{fqdn: apiName(rr.Name, zone), rtype: rr.Type}
		if _, ok := groups[key]; !ok {
			order = append(order, key)
		}
		groups[key] = append(groups[key], rr)
	}
	return order, groups, nil
}

// canonicalSet converts an Edge DNS record set to canonical libdns RRs.
func canonicalSet(zone string, rs *dns.RecordSet) []libdns.RR {
	if rs == nil {
		return nil
	}
	recs := fromRecordSet(zone, *rs)
	out := make([]libdns.RR, len(recs))
	for i, r := range recs {
		out[i] = canonical(r)
	}
	return out
}

func containsData(rrs []libdns.RR, data string) bool {
	for _, rr := range rrs {
		if rr.Data == data {
			return true
		}
	}
	return false
}

func typed(rrs []libdns.RR) []libdns.Record {
	out := make([]libdns.Record, len(rrs))
	for i, rr := range rrs {
		out[i] = parseRR(rr)
	}
	return out
}

func withTTL(rrs []libdns.RR, ttl int) []libdns.RR {
	out := make([]libdns.RR, len(rrs))
	for i, rr := range rrs {
		rr.TTL = time.Duration(ttl) * time.Second
		out[i] = rr
	}
	return out
}

// AppendRecords adds records to the zone and returns the records added.
// Records that already exist are left alone and not returned.
func (p *Provider) AppendRecords(ctx context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	c, err := p.getClient()
	if err != nil {
		return nil, err
	}
	order, groups, err := group(zone, recs)
	if err != nil {
		return nil, err
	}
	defer p.lockZone(apiZone(zone))()

	var added []libdns.Record
	for _, key := range order {
		existing, err := getRecordSet(ctx, c, zone, key)
		if err != nil {
			return added, err
		}

		if existing == nil {
			ttl := ttlSeconds(groups[key][0].TTL)
			body, err := recordSetFor(key, ttl, groups[key])
			if err != nil {
				return added, err
			}
			if err := c.CreateRecord(ctx, dns.CreateRecordRequest{Zone: apiZone(zone), Record: body}); err != nil {
				return added, fmt.Errorf("akamai: creating %s %s: %w", key.fqdn, key.rtype, err)
			}
			added = append(added, typed(withTTL(dedupe(groups[key]), ttl))...)
			continue
		}

		current := canonicalSet(zone, existing)
		var fresh []libdns.RR
		for _, rr := range dedupe(groups[key]) {
			if !containsData(current, rr.Data) {
				fresh = append(fresh, rr)
			}
		}
		if len(fresh) == 0 {
			continue
		}
		body, err := recordSetFor(key, existing.TTL, append(current, fresh...))
		if err != nil {
			return added, err
		}
		if err := c.UpdateRecord(ctx, dns.UpdateRecordRequest{Zone: apiZone(zone), Record: body}); err != nil {
			return added, fmt.Errorf("akamai: updating %s %s: %w", key.fqdn, key.rtype, err)
		}
		added = append(added, typed(withTTL(fresh, existing.TTL))...)
	}
	return added, nil
}

func dedupe(rrs []libdns.RR) []libdns.RR {
	var out []libdns.RR
	for _, rr := range rrs {
		if !containsData(out, rr.Data) {
			out = append(out, rr)
		}
	}
	return out
}

// SetRecords makes each (name, type) record set in the input consist of
// exactly the input records, and returns the records set.
func (p *Provider) SetRecords(ctx context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	c, err := p.getClient()
	if err != nil {
		return nil, err
	}
	order, groups, err := group(zone, recs)
	if err != nil {
		return nil, err
	}
	defer p.lockZone(apiZone(zone))()

	var set []libdns.Record
	for _, key := range order {
		desired := dedupe(groups[key])
		ttl := ttlSeconds(desired[0].TTL)
		existing, err := getRecordSet(ctx, c, zone, key)
		if err != nil {
			return set, err
		}
		result := typed(withTTL(desired, ttl))
		if existing != nil && existing.TTL == ttl && sameData(canonicalSet(zone, existing), desired) {
			set = append(set, result...)
			continue
		}
		body, err := recordSetFor(key, ttl, desired)
		if err != nil {
			return set, err
		}
		if existing == nil {
			err = c.CreateRecord(ctx, dns.CreateRecordRequest{Zone: apiZone(zone), Record: body})
		} else {
			err = c.UpdateRecord(ctx, dns.UpdateRecordRequest{Zone: apiZone(zone), Record: body})
		}
		if err != nil {
			return set, fmt.Errorf("akamai: setting %s %s: %w", key.fqdn, key.rtype, err)
		}
		set = append(set, result...)
	}
	return set, nil
}

func sameData(a, b []libdns.RR) bool {
	a, b = dedupe(a), dedupe(b)
	if len(a) != len(b) {
		return false
	}
	for _, rr := range a {
		if !containsData(b, rr.Data) {
			return false
		}
	}
	return true
}

// DeleteRecords deletes matching records from the zone and returns the
// records deleted. An empty Type, zero TTL or empty Data in an input record
// matches any value.
func (p *Provider) DeleteRecords(ctx context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	c, err := p.getClient()
	if err != nil {
		return nil, err
	}

	type filter struct {
		fqdn  string
		rtype string
		ttl   time.Duration
		data  string
	}
	var filters []filter
	wildcardType := false
	for _, rec := range recs {
		rr := rec.RR()
		if rr.Name == "" {
			return nil, fmt.Errorf("akamai: record to delete has empty name (use \"@\" for the zone apex)")
		}
		f := filter{fqdn: apiName(rr.Name, zone), rtype: strings.ToUpper(rr.Type), ttl: rr.TTL}
		if rr.Data != "" {
			if f.rtype == "" {
				f.data = rr.Data
			} else {
				f.data = canonical(rr).Data
			}
		}
		if f.rtype == "" {
			wildcardType = true
		}
		filters = append(filters, f)
	}
	if len(filters) == 0 {
		return nil, nil
	}

	defer p.lockZone(apiZone(zone))()

	// Collect the candidate record sets.
	sets := make(map[rrsetKey]*dns.RecordSet)
	var order []rrsetKey
	addSet := func(rs *dns.RecordSet) {
		key := rrsetKey{fqdn: strings.TrimSuffix(rs.Name, "."), rtype: strings.ToUpper(rs.Type)}
		if _, ok := sets[key]; !ok {
			order = append(order, key)
			sets[key] = rs
		}
	}
	if wildcardType {
		all, err := p.getRecordSets(ctx, c, zone)
		if err != nil {
			return nil, err
		}
		for i := range all {
			addSet(&all[i])
		}
	} else {
		for _, f := range filters {
			key := rrsetKey{fqdn: f.fqdn, rtype: f.rtype}
			if _, ok := sets[key]; ok {
				continue
			}
			rs, err := getRecordSet(ctx, c, zone, key)
			if err != nil {
				return nil, err
			}
			if rs != nil {
				addSet(rs)
			}
		}
	}

	var deleted []libdns.Record
	for _, key := range order {
		rs := sets[key]
		current := canonicalSet(zone, rs)
		var keep, gone []libdns.RR
		for _, rr := range current {
			matched := false
			for _, f := range filters {
				if f.fqdn == key.fqdn &&
					(f.rtype == "" || f.rtype == key.rtype) &&
					(f.ttl == 0 || f.ttl == rr.TTL) &&
					(f.data == "" || f.data == rr.Data) {
					matched = true
					break
				}
			}
			if matched {
				gone = append(gone, rr)
			} else {
				keep = append(keep, rr)
			}
		}
		if len(gone) == 0 {
			continue
		}
		if len(keep) == 0 {
			err = c.DeleteRecord(ctx, dns.DeleteRecordRequest{Zone: apiZone(zone), Name: key.fqdn, RecordType: key.rtype})
			if isNotFound(err) {
				err = nil
			}
		} else {
			var body *dns.RecordBody
			body, err = recordSetFor(key, rs.TTL, keep)
			if err == nil {
				err = c.UpdateRecord(ctx, dns.UpdateRecordRequest{Zone: apiZone(zone), Record: body})
			}
		}
		if err != nil {
			return deleted, fmt.Errorf("akamai: deleting from %s %s: %w", key.fqdn, key.rtype, err)
		}
		deleted = append(deleted, typed(gone)...)
	}
	return deleted, nil
}

// ListZones lists the primary and secondary zones the API client can see.
func (p *Provider) ListZones(ctx context.Context) ([]libdns.Zone, error) {
	c, err := p.getClient()
	if err != nil {
		return nil, err
	}
	var zones []libdns.Zone
	for page := 1; ; page++ {
		resp, err := c.ListZones(ctx, dns.ListZonesRequest{
			ContractIDs: strings.Join(p.ContractIDs, ","),
			Page:        page,
			PageSize:    recordSetPageSize,
		})
		if err != nil {
			return nil, fmt.Errorf("akamai: listing zones: %w", err)
		}
		for _, z := range resp.Zones {
			zones = append(zones, libdns.Zone{Name: strings.TrimSuffix(z.Zone, ".") + "."})
		}
		if resp.Metadata == nil || len(resp.Zones) == 0 ||
			page*max(resp.Metadata.PageSize, 1) >= resp.Metadata.TotalElements {
			return zones, nil
		}
	}
}

// Interface guards
var (
	_ libdns.RecordGetter   = (*Provider)(nil)
	_ libdns.RecordAppender = (*Provider)(nil)
	_ libdns.RecordSetter   = (*Provider)(nil)
	_ libdns.RecordDeleter  = (*Provider)(nil)
	_ libdns.ZoneLister     = (*Provider)(nil)
)
