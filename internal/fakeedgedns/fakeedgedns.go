// Package fakeedgedns is an in-memory stand-in for the subset of the Akamai
// Edge DNS v2 API (config-dns) that this provider uses. It is for tests only.
//
// It models record sets keyed by (owner name, type), stores rdata strings as
// received, and returns the status codes the edgegrid client expects. It does
// not verify EdgeGrid signatures and does not reproduce server-side rdata
// normalization, so behavior that depends on how the real API rewrites rdata
// must be checked against a live account.
package fakeedgedns

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"strconv"
	"strings"
	"sync"
)

type recordSet struct {
	Name  string   `json:"name"`
	Type  string   `json:"type"`
	TTL   int      `json:"ttl"`
	Rdata []string `json:"rdata"`
}

type key struct{ name, rtype string }

// Server is a fake Edge DNS API.
type Server struct {
	*httptest.Server

	mu    sync.Mutex
	zones map[string]map[key]*recordSet

	// Requests counts requests by "METHOD path-template".
	Requests map[string]int
}

// New starts a TLS fake serving the given zones (without trailing dots).
// Each zone starts with SOA and NS record sets at the apex.
func New(zones ...string) *Server {
	s := &Server{zones: map[string]map[key]*recordSet{}, Requests: map[string]int{}}
	for _, z := range zones {
		s.zones[z] = map[key]*recordSet{
			{z, "SOA"}: {Name: z, Type: "SOA", TTL: 86400, Rdata: []string{"a1-1.akam.net. hostmaster." + z + ". 1 3600 600 604800 300"}},
			{z, "NS"}:  {Name: z, Type: "NS", TTL: 86400, Rdata: []string{"a1-1.akam.net.", "a2-2.akam.net."}},
		}
	}
	s.Server = httptest.NewTLSServer(http.HandlerFunc(s.serve))
	return s
}

// Host returns the host:port to use as the EdgeGrid host.
func (s *Server) Host() string {
	return strings.TrimPrefix(s.URL, "https://")
}

// Put stores a record set directly, bypassing the API.
func (s *Server) Put(zone, name, rtype string, ttl int, rdata ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.zones[zone][key{name, rtype}] = &recordSet{Name: name, Type: rtype, TTL: ttl, Rdata: rdata}
}

// Get returns a stored record set's TTL and rdata, and whether it exists.
func (s *Server) Get(zone, name, rtype string) (int, []string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rs, ok := s.zones[zone][key{name, rtype}]
	if !ok {
		return 0, nil, false
	}
	return rs.TTL, append([]string(nil), rs.Rdata...), true
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func problem(w http.ResponseWriter, code int, title string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"type":   "https://problems.luna.akamaiapis.net/authoritative-dns/" + strings.ReplaceAll(strings.ToLower(title), " ", "-"),
		"title":  title,
		"status": code,
		"detail": title,
	})
}

func (s *Server) serve(w http.ResponseWriter, r *http.Request) {
	if !strings.HasPrefix(r.Header.Get("Authorization"), "EG1-HMAC-SHA256 ") {
		problem(w, http.StatusUnauthorized, "Not authorized")
		return
	}
	parts := strings.Split(strings.Trim(strings.TrimPrefix(r.URL.Path, "/config-dns/v2"), "/"), "/")

	s.mu.Lock()
	defer s.mu.Unlock()

	switch {
	case len(parts) == 1 && parts[0] == "zones" && r.Method == http.MethodGet:
		s.Requests["GET zones"]++
		s.listZones(w, r)
	case len(parts) == 3 && parts[0] == "zones" && parts[2] == "recordsets" && r.Method == http.MethodGet:
		s.Requests["GET recordsets"]++
		s.listRecordSets(w, r, parts[1])
	case len(parts) == 6 && parts[0] == "zones" && parts[2] == "names" && parts[4] == "types":
		s.Requests[r.Method+" record"]++
		s.record(w, r, parts[1], parts[3], parts[5])
	default:
		problem(w, http.StatusNotFound, "Not found")
	}
}

func (s *Server) listZones(w http.ResponseWriter, r *http.Request) {
	var names []string
	for z := range s.zones {
		names = append(names, z)
	}
	sort.Strings(names)
	page, size := paging(r, len(names))
	lo, hi := window(page, size, len(names))
	zones := []map[string]any{}
	for _, z := range names[lo:hi] {
		zones = append(zones, map[string]any{"zone": z, "type": "PRIMARY", "contractId": "C-0NTR4CT"})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"metadata": map[string]any{"page": page, "pageSize": size, "totalElements": len(names), "contractIds": []string{"C-0NTR4CT"}},
		"zones":    zones,
	})
}

func (s *Server) listRecordSets(w http.ResponseWriter, r *http.Request, zone string) {
	z, ok := s.zones[zone]
	if !ok {
		problem(w, http.StatusNotFound, "Zone not found")
		return
	}
	sets := make([]*recordSet, 0, len(z))
	for _, rs := range z {
		sets = append(sets, rs)
	}
	sort.Slice(sets, func(i, j int) bool {
		if sets[i].Name != sets[j].Name {
			return sets[i].Name < sets[j].Name
		}
		return sets[i].Type < sets[j].Type
	})
	page, size := paging(r, len(sets))
	if r.URL.Query().Get("showAll") == "true" {
		page, size = 1, max(len(sets), 1)
	}
	lo, hi := window(page, size, len(sets))
	last := max((len(sets)+size-1)/size, 1)
	writeJSON(w, http.StatusOK, map[string]any{
		"metadata":   map[string]any{"page": page, "pageSize": size, "lastPage": last, "totalElements": len(sets)},
		"recordsets": sets[lo:hi],
	})
}

func paging(r *http.Request, total int) (page, size int) {
	page, _ = strconv.Atoi(r.URL.Query().Get("page"))
	size, _ = strconv.Atoi(r.URL.Query().Get("pageSize"))
	if page < 1 {
		page = 1
	}
	if size < 1 {
		size = 25
	}
	return page, size
}

func window(page, size, total int) (int, int) {
	lo := min((page-1)*size, total)
	return lo, min(lo+size, total)
}

func (s *Server) record(w http.ResponseWriter, r *http.Request, zone, name, rtype string) {
	z, ok := s.zones[zone]
	if !ok {
		problem(w, http.StatusNotFound, "Zone not found")
		return
	}
	if name != zone && !strings.HasSuffix(name, "."+zone) {
		problem(w, http.StatusBadRequest, "Name not in zone")
		return
	}
	k := key{name, rtype}
	existing, exists := z[k]

	switch r.Method {
	case http.MethodGet:
		if !exists {
			problem(w, http.StatusNotFound, "Record set not found")
			return
		}
		writeJSON(w, http.StatusOK, existing)

	case http.MethodPost, http.MethodPut:
		if r.Method == http.MethodPost && exists {
			problem(w, http.StatusConflict, "Record set already exists")
			return
		}
		if r.Method == http.MethodPut && !exists {
			problem(w, http.StatusNotFound, "Record set not found")
			return
		}
		var body recordSet
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			problem(w, http.StatusBadRequest, "Bad JSON: "+err.Error())
			return
		}
		if body.Name != name || body.Type != rtype {
			problem(w, http.StatusBadRequest, fmt.Sprintf("Body %s %s does not match path", body.Name, body.Type))
			return
		}
		if body.TTL <= 0 || len(body.Rdata) == 0 {
			problem(w, http.StatusBadRequest, "TTL and rdata are required")
			return
		}
		seen := map[string]bool{}
		for _, d := range body.Rdata {
			if seen[d] {
				problem(w, http.StatusBadRequest, "Duplicate rdata")
				return
			}
			seen[d] = true
		}
		if rtype == "CNAME" && len(body.Rdata) != 1 {
			problem(w, http.StatusBadRequest, "CNAME must have exactly one rdata")
			return
		}
		z[k] = &body
		code := http.StatusOK
		if r.Method == http.MethodPost {
			code = http.StatusCreated
		}
		writeJSON(w, code, body)

	case http.MethodDelete:
		if !exists {
			problem(w, http.StatusNotFound, "Record set not found")
			return
		}
		delete(z, k)
		w.WriteHeader(http.StatusNoContent)

	default:
		problem(w, http.StatusMethodNotAllowed, "Method not allowed")
	}
}
