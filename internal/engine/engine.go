// Package engine implements the gseer query language and search execution.
// Default search reads the latest valid projection (active assets); filters
// narrow by type, source, country; pagination is deterministic (stable ORDER
// BY), so identical database + query always yield identical results.
package engine

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"github.com/Lutfifakee-Project/gseer/internal/store"
)

// Term is one query term.
type Term struct {
	Field string // "", "ip", "cidr", "net", "domain", "port", "service", "type", "source", "country", "asn", "prefix"
	Value string
}

// Query is a parsed search query.
type Query struct {
	Terms        []Term
	Type         string // --type filter
	Source       string // --source filter
	Country      string // --country filter
	IncludeStale bool   // --include-stale
	Exact        bool   // --exact
	Limit        int
	Offset       int
	Status       string // status=active|inactive|stale (explicit filter)
	History      bool   // --history
	After        string // --after (RFC3339, observation filter for history)
	Before       string // --before
}

var queryFields = map[string]bool{
	"ip": true, "cidr": true, "net": true, "domain": true, "port": true,
	"service": true, "type": true, "source": true, "country": true,
	// v2.1 additive fields (A-3: the 9-field grammar is locked; asn/prefix
	// are new fields, existing behavior untouched): asn:13335 / asn:100-200
	// query the ip_asn + prefix_announce accelerators; prefix:<cidr> matches
	// announced prefixes only (delegated allocations use cidr:).
	"asn": true, "prefix": true,
	// B-P7 search-intelligence fields (fingerprint-first): the fingerprint
	// attrs (app/product/version/product_version/protocol) live in the
	// asset projection's latest_attrs; hostname is a domain alias; status
	// is the active/stale filter.
	"app": true, "product": true, "product_version": true,
	"version": true, "protocol": true, "hostname": true, "status": true,
	// tld is a generic latest-attr field (v0.4.1, additive): the
	// majestic-million source carries the registrable TLD as data
	// (tld=com / tld=id), and any future source may too.
	"tld": true,
}

// supportedFieldList is the supported-field message of the parser errors.
const supportedFieldList = "ip, cidr, net, domain, port, service, type, source, country, asn, prefix, app, product, product_version, version, protocol, hostname, status, tld"

// ParseQuery parses the query string into terms. Both syntaxes are accepted:
// "ip 192.0.2.1" (field token followed by value token) and "ip:192.0.2.1".
func ParseQuery(q string) (*Query, error) {
	res := &Query{}
	toks := strings.Fields(q)
	for i := 0; i < len(toks); i++ {
		tok := toks[i]
		// space syntax: known field followed by its value token
		if queryFields[tok] && i+1 < len(toks) && !queryFields[toks[i+1]] {
			if err := addTerm(res, tok, toks[i+1]); err != nil {
				return nil, err
			}
			i++
			continue
		}
		// field=value syntax (B-P7): known fields only — a token carrying
		// '=' for an UNKNOWN field falls through to the bare term (free
		// text), matching the injection evidence ("total=0" is a bare
		// token, never a failed field query).
		if j := strings.IndexByte(tok, '='); j > 0 {
			field := strings.ToLower(tok[:j])
			val := tok[j+1:]
			if queryFields[field] {
				if val == "" {
					return nil, fmt.Errorf("empty value for %q term", field)
				}
				if err := addTerm(res, field, val); err != nil {
					return nil, err
				}
				continue
			}
		}
		// colon syntax
		if j := strings.IndexByte(tok, ':'); j > 0 {
			field := strings.ToLower(tok[:j])
			val := tok[j+1:]
			if !queryFields[field] {
				return nil, fmt.Errorf("unknown query field %q (supported: %s)", field, supportedFieldList)
			}
			if val == "" {
				return nil, fmt.Errorf("empty value for %q term", field)
			}
			if err := addTerm(res, field, val); err != nil {
				return nil, err
			}
			continue
		}
		res.Terms = append(res.Terms, Term{Field: "", Value: tok})
	}
	return res, nil
}

func addTerm(q *Query, field, val string) error {
	switch field {
	case "ip", "cidr", "net", "domain", "port", "service", "asn", "prefix":
		q.Terms = append(q.Terms, Term{Field: field, Value: val})
		return nil
	case "app", "product", "product_version", "version", "protocol", "tld":
		q.Terms = append(q.Terms, Term{Field: field, Value: strings.ToLower(val)})
		return nil
	case "hostname":
		// hostname is the domain alias (B-P7): same search semantics.
		q.Terms = append(q.Terms, Term{Field: "domain", Value: val})
		return nil
	case "status":
		v := strings.ToLower(val)
		switch v {
		case "active", "inactive", "stale":
			q.Status = v
		default:
			return fmt.Errorf("status %q must be active, inactive or stale", val)
		}
		return nil
	case "type":
		q.Type = strings.ToLower(val)
		return nil
	case "source":
		q.Source = val
		return nil
	case "country":
		q.Country = strings.ToUpper(val)
		return nil
	}
	return fmt.Errorf("unknown query field %q", field)
}

// AssetRow is one search result.
type AssetRow struct {
	AssetID   string         `json:"asset_id"`
	Type      string         `json:"type"`
	Value     string         `json:"value"`
	FirstSeen string         `json:"first_seen"`
	LastSeen  string         `json:"last_seen"`
	Active    bool           `json:"active"`
	Country   string         `json:"country,omitempty"`
	Attrs     map[string]any `json:"attrs,omitempty"`
	Sources   []string       `json:"sources"`
}

// HistoryRow is one historical observation.
type HistoryRow struct {
	AssetID    string         `json:"asset_id"`
	AssetValue string         `json:"asset"`
	Type       string         `json:"type"`
	ObservedAt string         `json:"observed_at"`
	Source     string         `json:"source"`
	SourceKind string         `json:"source_kind"`
	SourceRef  string         `json:"source_ref"`
	Country    string         `json:"country,omitempty"`
	Attrs      map[string]any `json:"attrs,omitempty"`
}

// Result is a search result.
type Result struct {
	Query      string       `json:"query"`
	Total      int64        `json:"total"`
	Limit      int          `json:"limit"`
	Offset     int          `json:"offset"`
	Results    []AssetRow   `json:"results"`
	History    []HistoryRow `json:"history,omitempty"`
	Dataset    DatasetInfo  `json:"dataset"`
	DurationMS float64      `json:"duration_ms"`
}

// DatasetInfo summarizes the backing dataset for a result.
type DatasetInfo struct {
	Version   string `json:"version"`
	Snapshot  string `json:"snapshot_id"`
	NewestObs string `json:"newest_observation"`
}

// Search executes the query against the store.
func Search(db *store.DB, q *Query) (*Result, error) {
	res := &Result{Limit: q.Limit, Offset: q.Offset, Results: []AssetRow{}}
	where, args := baseFilters(q)
	terms, tArgs, targets, err := applyTerms(q, where, args)
	if err != nil {
		return nil, err
	}
	terms, tArgs, err = containmentTerms(db, targets, terms, tArgs)
	if err != nil {
		return nil, err
	}
	if err := runSearchQuery(db, q, strings.Join(terms, " AND "), tArgs, res); err != nil {
		return nil, err
	}
	return res, nil
}

// baseFilters builds the WHERE conditions implied by the query flags
// (type, staleness, country, source).
func baseFilters(q *Query) ([]string, []any) {
	where := []string{"1=1"}
	var args []any

	if q.Type != "" {
		where = append(where, "type = ?")
		args = append(args, q.Type)
	}
	// an explicit status= filter replaces the default active-only filter
	// (inactive and stale both describe assets unseen in the latest run)
	switch q.Status {
	case "active":
		where = append(where, "active = 1")
	case "inactive", "stale":
		where = append(where, "active = 0")
	default:
		if !q.IncludeStale {
			where = append(where, "active = 1")
		}
	}
	if q.Country != "" {
		where = append(where, "country = ?")
		args = append(args, q.Country)
	}
	if q.Source != "" {
		where = append(where, "EXISTS (SELECT 1 FROM observations o WHERE o.asset_id = assets.asset_id AND o.source_name = ?)")
		args = append(args, q.Source)
	}
	return where, args
}

// applyTerms translates query terms into SQL conditions.  Containment
// targets ("net <ip>") are collected instead of translated: containment is
// evaluated in Go over cidr assets (see containmentTerms).
func applyTerms(q *Query, where []string, args []any) ([]string, []any, []netip.Addr, error) {
	terms := where
	tArgs := args
	var containmentTargets []netip.Addr

	for _, t := range q.Terms {
		var err error
		switch t.Field {
		case "ip", "cidr", "net":
			terms, tArgs, containmentTargets, err = ipCidrNetTerm(t, terms, tArgs, containmentTargets)
		case "domain":
			terms, tArgs = domainTerm(t, terms, tArgs)
		case "port":
			terms, tArgs, err = portTerm(t, terms, tArgs)
		case "asn":
			terms, tArgs, err = asnTerm(t, terms, tArgs)
		case "prefix":
			terms, tArgs, err = prefixTerm(t, terms, tArgs)
		case "service":
			terms, tArgs = serviceTerm(q, t, terms, tArgs)
		case "app":
			terms, tArgs = appTerm(q, t, terms, tArgs)
		case "product":
			terms, tArgs = productTerm(t, terms, tArgs)
		case "product_version", "version":
			terms, tArgs = versionTerm(t, terms, tArgs)
		case "protocol":
			terms, tArgs = protocolTerm(t, terms, tArgs)
		case "tld":
			terms, tArgs = tldTerm(t, terms, tArgs)
		case "":
			terms, tArgs = bareTerm(t, terms, tArgs)
		}
		if err != nil {
			return nil, nil, nil, err
		}
	}
	return terms, tArgs, containmentTargets, nil
}

// ipCidrNetTerm handles the ip:, cidr: and net: (containment) terms.
func ipCidrNetTerm(t Term, terms []string, args []any, targets []netip.Addr) ([]string, []any, []netip.Addr, error) {
	switch t.Field {
	case "ip":
		addr, err := netip.ParseAddr(t.Value)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("ip %q: %v", t.Value, err)
		}
		terms = append(terms, "type = 'ip' AND value = ?")
		args = append(args, addr.String())
	case "cidr":
		p, err := netip.ParsePrefix(t.Value)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("cidr %q: %v", t.Value, err)
		}
		terms = append(terms, "type = 'cidr' AND value = ?")
		args = append(args, p.Masked().String())
	case "net":
		addr, err := netip.ParseAddr(t.Value)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("net %q: %v", t.Value, err)
		}
		targets = append(targets, addr)
	}
	return terms, args, targets, nil
}

// domainTerm handles the domain: term.  Early returns replace the former
// if/else-if chain: wildcard ("*.example.com"), substring ("~pattern") and
// exact domains produce different SQL conditions.
func domainTerm(t Term, terms []string, args []any) ([]string, []any) {
	dom := strings.TrimSuffix(strings.ToLower(t.Value), ".")
	if strings.HasPrefix(dom, "*.") {
		base := dom[2:]
		terms = append(terms, "(type = 'domain' AND (value = ? OR value LIKE ?))")
		args = append(args, base, "%."+base)
		return terms, args
	}
	if strings.HasPrefix(dom, "~") {
		terms = append(terms, "(type = 'domain' AND value LIKE ?)")
		args = append(args, "%"+dom[1:]+"%")
		return terms, args
	}
	terms = append(terms, "type = 'domain' AND value = ?")
	args = append(args, dom)
	return terms, args
}

// portTerm handles the port: term against the service_ports index.
func portTerm(t Term, terms []string, args []any) ([]string, []any, error) {
	port, err := strconv.Atoi(t.Value)
	if err != nil || port < 0 || port > 65535 {
		return nil, nil, fmt.Errorf("port %q must be 0-65535", t.Value)
	}
	terms = append(terms, "type = 'service' AND asset_id IN (SELECT asset_id FROM service_ports WHERE port = ?)")
	args = append(args, port)
	return terms, args, nil
}

// asnTerm handles the asn: term over the ip_asn / prefix_announce
// accelerators.
func asnTerm(t Term, terms []string, args []any) ([]string, []any, error) {
	lo, hi, err := parseASNRange(t.Value)
	if err != nil {
		return nil, nil, err
	}
	// accelerator lookup: ip records via ip_asn, cidr records via
	// prefix_announce (migration 003). The whole disjunction must be
	// wrapped: WHERE is built by AND-joining terms and AND binds
	// tighter than OR — an un-wrapped OR would bypass every other
	// filter (active, type, source, ...) for cidr results.
	terms = append(terms, "((type = 'ip' AND value IN (SELECT asset_value FROM ip_asn WHERE asn >= ? AND asn <= ?))"+
		" OR (type = 'cidr' AND value IN (SELECT prefix FROM prefix_announce WHERE asn >= ? AND asn <= ?)))")
	args = append(args, lo, hi, lo, hi)
	return terms, args, nil
}

// prefixTerm handles the prefix: term — announced prefixes only.
func prefixTerm(t Term, terms []string, args []any) ([]string, []any, error) {
	p, err := netip.ParsePrefix(t.Value)
	if err != nil {
		return nil, nil, fmt.Errorf("prefix %q: %v", t.Value, err)
	}
	// announced prefixes only: the prefix must exist in the
	// prefix_announce accelerator (delegated allocations use cidr:)
	terms = append(terms, "type = 'cidr' AND value = ? AND value IN (SELECT prefix FROM prefix_announce)")
	args = append(args, p.Masked().String())
	return terms, args, nil
}

// serviceTerm handles the service: term (substring unless --exact).
func serviceTerm(q *Query, t Term, terms []string, args []any) ([]string, []any) {
	name := strings.ToLower(t.Value)
	if q.Exact {
		terms = append(terms, "type = 'service' AND value = ?")
		args = append(args, name)
		return terms, args
	}
	terms = append(terms, "type = 'service' AND value LIKE ?")
	args = append(args, "%"+name+"%")
	return terms, args
}

// appTerm handles the app= term fingerprint-first: an exact match on the
// asset's latest fingerprint attr, with the service-name fallback for bare
// protocol names ("app=https" also finds the https services; "app=ht"
// finds them all as a substring unless --exact). The whole disjunction is
// wrapped: WHERE is AND-joined, and an un-wrapped OR would bypass every
// other filter for the fallback branch.
func appTerm(q *Query, t Term, terms []string, args []any) ([]string, []any) {
	v := strings.ToLower(t.Value)
	if q.Exact {
		terms = append(terms, "LOWER(json_extract(latest_attrs, '$.app')) = ?")
		args = append(args, v)
		return terms, args
	}
	terms = append(terms, "(LOWER(json_extract(latest_attrs, '$.app')) = ? OR (type = 'service' AND value LIKE ?))")
	args = append(args, v, "%"+v+"%")
	return terms, args
}

// productTerm handles product= strictly: an exact match on the asset's
// latest product fingerprint attr.
func productTerm(t Term, terms []string, args []any) ([]string, []any) {
	terms = append(terms, "LOWER(json_extract(latest_attrs, '$.product')) = ?")
	args = append(args, strings.ToLower(t.Value))
	return terms, args
}

// versionTerm handles version=/product_version= as a semver prefix match
// over both version attrs (version=6.4 matches 6.4.2; version=6.4.2 exact).
func versionTerm(t Term, terms []string, args []any) ([]string, []any) {
	v := strings.ToLower(t.Value)
	terms = append(terms, "(LOWER(COALESCE(json_extract(latest_attrs, '$.version'), '')) LIKE ?"+
		" OR LOWER(COALESCE(json_extract(latest_attrs, '$.product_version'), '')) LIKE ?)")
	args = append(args, v+"%", v+"%")
	return terms, args
}

// protocolTerm handles protocol=: the fingerprint attr on any asset, or the
// service_ports accelerator for services (wrapped disjunction).
func protocolTerm(t Term, terms []string, args []any) ([]string, []any) {
	v := strings.ToLower(t.Value)
	terms = append(terms, "(LOWER(COALESCE(json_extract(latest_attrs, '$.protocol'), '')) = ?"+
		" OR (type = 'service' AND asset_id IN (SELECT asset_id FROM service_ports WHERE protocol = ?)))")
	args = append(args, v, v)
	return terms, args
}

// tldTerm handles tld=: exact match over the latest-attrs tld (the
// majestic-million source carries the registrable TLD as data). A leading
// dot is accepted and ignored ("tld=.id" == "tld=id", FOFA-style).
func tldTerm(t Term, terms []string, args []any) ([]string, []any) {
	v := strings.ToLower(strings.TrimPrefix(t.Value, "."))
	terms = append(terms, "LOWER(COALESCE(json_extract(latest_attrs, '$.tld'), '')) = ?")
	args = append(args, v)
	return terms, args
}

// bareTerm handles a bare (field-less) token: exact value across types,
// domain suffix, service contains.
func bareTerm(t Term, terms []string, args []any) ([]string, []any) {
	bare := strings.TrimSuffix(strings.ToLower(t.Value), ".")
	if addr, err := netip.ParseAddr(bare); err == nil {
		terms = append(terms, "type = 'ip' AND value = ?")
		args = append(args, addr.String())
		return terms, args
	}
	if p, err := netip.ParsePrefix(bare); err == nil {
		terms = append(terms, "type = 'cidr' AND value = ?")
		args = append(args, p.Masked().String())
		return terms, args
	}
	if strings.HasPrefix(bare, "*.") {
		base := bare[2:]
		terms = append(terms, "(type = 'domain' AND (value = ? OR value LIKE ?))")
		args = append(args, base, "%."+base)
		return terms, args
	}
	terms = append(terms, "(value = ? OR (type = 'domain' AND value LIKE ?) OR (type = 'service' AND value LIKE ?))")
	args = append(args, bare, "%."+bare, "%"+bare+"%")
	return terms, args
}

// containmentTerms translates the collected containment targets into a SQL
// condition over the Go-side containment result set.
func containmentTerms(db *store.DB, targets []netip.Addr, terms []string, tArgs []any) ([]string, []any, error) {
	if len(targets) == 0 {
		return terms, tArgs, nil
	}
	matched, err := containingPrefixesCached(db, targets)
	if err != nil {
		return nil, nil, err
	}
	if len(matched) == 0 {
		terms = append(terms, "0 = 1") // impossible condition, empty result
	} else {
		ph := strings.Repeat("?,", len(matched))
		ph = ph[:len(ph)-1]
		terms = append(terms, "(type = 'cidr' AND value IN ("+ph+"))")
		for _, m := range matched {
			tArgs = append(tArgs, m)
		}
	}
	return terms, tArgs, nil
}

// runSearchQuery executes the COUNT and SELECT queries for the assembled WHERE
// clause, scans result rows and attaches observation history when requested.
func runSearchQuery(db *store.DB, q *Query, whereSQL string, tArgs []any, res *Result) error {
	// total count
	var total int64
	if err := db.QueryRow("SELECT COUNT(*) FROM assets WHERE "+whereSQL, tArgs...).Scan(&total); err != nil {
		return err
	}
	res.Total = total

	rows, err := db.Query("SELECT asset_id, type, value, first_seen, last_seen, active, country, latest_attrs, sources FROM assets WHERE "+whereSQL+
		" ORDER BY type, value LIMIT ? OFFSET ?", append(tArgs, q.Limit, q.Offset)...)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var r AssetRow
		var active int
		var attrsJSON, sourcesJSON string
		if err := rows.Scan(&r.AssetID, &r.Type, &r.Value, &r.FirstSeen, &r.LastSeen, &active, &r.Country, &attrsJSON, &sourcesJSON); err != nil {
			return err
		}
		r.Active = active == 1
		_ = jsonUnmarshal(attrsJSON, &r.Attrs)
		_ = jsonUnmarshal(sourcesJSON, &r.Sources)
		res.Results = append(res.Results, r)
	}
	if err := rows.Err(); err != nil {
		return err
	}

	if q.History {
		hist, err := historyFor(db, res.Results, q.After, q.Before, 2000)
		if err != nil {
			return err
		}
		res.History = hist
	}
	return nil
}

// parseASNRange parses an asn term value: "13335" (single AS) or
// "13335-13400" (inclusive range). Ranges must be well-ordered.
func parseASNRange(v string) (int64, int64, error) {
	v = strings.TrimSpace(strings.ToUpper(v))
	if i := strings.IndexByte(v, '-'); i > 0 {
		lo, err := strconv.ParseUint(strings.TrimSpace(strings.TrimPrefix(v[:i], "AS")), 10, 32)
		if err != nil || lo == 0 {
			return 0, 0, fmt.Errorf("asn %q: bad range start", v)
		}
		hi, err := strconv.ParseUint(strings.TrimSpace(strings.TrimPrefix(v[i+1:], "AS")), 10, 32)
		if err != nil || hi == 0 {
			return 0, 0, fmt.Errorf("asn %q: bad range end", v)
		}
		if lo > hi {
			return 0, 0, fmt.Errorf("asn %q: range start after end", v)
		}
		return int64(lo), int64(hi), nil
	}
	n, err := strconv.ParseUint(strings.TrimPrefix(v, "AS"), 10, 32)
	if err != nil || n == 0 {
		return 0, 0, fmt.Errorf("asn %q must be a positive AS number or a lo-hi range", v)
	}
	return int64(n), int64(n), nil
}

// containingPrefixes loads cidr assets and filters those containing any target.
func containingPrefixes(db *store.DB, targets []netip.Addr) ([]string, error) {
	rows, err := db.Query("SELECT value FROM assets WHERE type = 'cidr'")
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return nil, err
		}
		p, err := netip.ParsePrefix(v)
		if err != nil {
			continue
		}
		for _, t := range targets {
			if p.Contains(t) {
				out = append(out, v)
				break
			}
		}
	}
	return out, rows.Err()
}

// historyFor fetches observation history for the given result assets.
func historyFor(db *store.DB, results []AssetRow, after, before string, max int) ([]HistoryRow, error) {
	if len(results) == 0 {
		return nil, nil
	}
	ph := strings.Repeat("?,", len(results))
	ph = ph[:len(ph)-1]
	args := make([]any, 0, len(results)+2)
	for _, r := range results {
		args = append(args, r.AssetID)
	}
	sqlStr := "SELECT asset_id, observed_at, source_name, source_kind, source_ref, country, attrs FROM observations WHERE asset_id IN (" + ph + ")"
	if after != "" {
		sqlStr += " AND observed_at >= ?"
		args = append(args, after)
	}
	if before != "" {
		sqlStr += " AND observed_at <= ?"
		args = append(args, before)
	}
	sqlStr += " ORDER BY asset_id, observed_at, source_name LIMIT ?"
	args = append(args, max)

	rows, err := db.Query(sqlStr, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []HistoryRow
	for rows.Next() {
		var h HistoryRow
		var attrsJSON string
		if err := rows.Scan(&h.AssetID, &h.ObservedAt, &h.Source, &h.SourceKind, &h.SourceRef, &h.Country, &attrsJSON); err != nil {
			return nil, err
		}
		_ = jsonUnmarshal(attrsJSON, &h.Attrs)
		out = append(out, h)
	}
	// fill asset values
	for i := range out {
		for _, r := range results {
			if r.AssetID == out[i].AssetID {
				out[i].AssetValue = r.Value
				out[i].Type = r.Type
				break
			}
		}
	}
	return out, rows.Err()
}
