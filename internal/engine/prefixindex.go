// Persistent CIDR containment index for the search engine.
//
// A point address is contained by exactly ONE prefix per prefix length
// (the prefix whose masked high bits equal the address's high bits), so
// containment lookup needs no scanning: for each length L, one binary
// search in the sorted key array of that length — at most 33 searches for
// IPv4 and 129 for IPv6.
//
// gseer is a CLI: every invocation is a fresh process, so the index is
// persisted next to the database (gseer.idx) with a stamp of
// (snapshot_id, asset count). The format is deliberately load-cheap:
// sorted fixed-size key arrays per prefix length (v4: uint32, v6: uint64
// pairs), no strings and no maps — a load is one file read (~25 MB at
// 1.5M prefixes), and prefixes are reconstructed from key+length only on
// lookup hits. Rebuilds happen once after an update (~2s per million cidr
// assets). Without the index, containment queries re-parse every cidr
// asset per invocation (~0.5s at 617k assets — the P2-2a baseline).
package engine

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"net/netip"
	"os"
	"time"

	"sort"
	"sync"

	"github.com/Lutfifakee-Project/gseer/internal/store"
)

const idxMagic = "GSIDX1"

// prefixIndex holds sorted key arrays per prefix length.
type prefixIndex struct {
	Stamp string
	V4    [][]uint32    // 33 arrays, index = prefix length
	V6    [][2][]uint64 // 129 arrays of (hi, lo) keys
}

func maskTop64(n int) uint64 {
	if n <= 0 {
		return 0
	}
	if n >= 64 {
		return ^uint64(0)
	}
	return ^uint64(0) << uint(64-n)
}

func maskTop32(n int) uint32 {
	if n <= 0 {
		return 0
	}
	if n >= 32 {
		return ^uint32(0)
	}
	return ^uint32(0) << uint(32-n)
}

// v6KeyOf returns the masked top-bits key of an address for prefix length
// bits.
func v6KeyOf(b [16]byte, bits int) [2]uint64 {
	hi := uint64(b[0])<<56 | uint64(b[1])<<48 | uint64(b[2])<<40 | uint64(b[3])<<32 |
		uint64(b[4])<<24 | uint64(b[5])<<16 | uint64(b[6])<<8 | uint64(b[7])
	lo := uint64(b[8])<<56 | uint64(b[9])<<48 | uint64(b[10])<<40 | uint64(b[11])<<32 |
		uint64(b[12])<<24 | uint64(b[13])<<16 | uint64(b[14])<<8 | uint64(b[15])
	if bits <= 64 {
		return [2]uint64{hi & maskTop64(bits), 0}
	}
	return [2]uint64{hi, lo & maskTop64(bits-64)}
}

func addrFromV6Key(k [2]uint64) netip.Addr {
	var b [16]byte
	for i := 0; i < 8; i++ {
		b[i] = byte((k[0] >> uint(56-8*i)) & 0xff)
		b[8+i] = byte((k[1] >> uint(56-8*i)) & 0xff)
	}
	out, _ := netip.AddrFromSlice(b[:])
	return out
}

// add records one cidr asset into its per-length key array.
func (idx *prefixIndex) add(p netip.Prefix, _ string) {
	p = p.Masked()
	addr := p.Addr()
	if addr.Is4In6() {
		addr = addr.Unmap()
		p = netip.PrefixFrom(addr, p.Bits()-96)
	}
	if addr.Is4() {
		if p.Bits() < 0 || p.Bits() > 32 {
			return
		}
		b := addr.As4()
		base := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
		idx.V4[p.Bits()] = append(idx.V4[p.Bits()], base&maskTop32(p.Bits()))
		return
	}
	L := p.Bits()
	if L < 0 || L > 128 {
		return
	}
	k := v6KeyOf(addr.As16(), L)
	idx.V6[L][0] = append(idx.V6[L][0], k[0])
	idx.V6[L][1] = append(idx.V6[L][1], k[1])
}

func sortV4(a []uint32) { sort.Slice(a, func(i, j int) bool { return a[i] < a[j] }) }

func sortV6(hi, lo []uint64) {
	type kv struct{ h, l uint64 }
	v := make([]kv, len(hi))
	for i := range hi {
		v[i] = kv{hi[i], lo[i]}
	}
	sort.Slice(v, func(i, j int) bool {
		if v[i].h != v[j].h {
			return v[i].h < v[j].h
		}
		return v[i].l < v[j].l
	})
	for i := range v {
		hi[i], lo[i] = v[i].h, v[i].l
	}
}

// lookup returns every stored prefix containing the target.
func (idx *prefixIndex) lookup(t netip.Addr) []string {
	var out []string
	if t.Is4() {
		b := t.As4()
		bits := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
		for L := 0; L <= 32; L++ {
			arr := idx.V4[L]
			if len(arr) == 0 {
				continue
			}
			key := bits & maskTop32(L)
			i := sort.Search(len(arr), func(i int) bool { return arr[i] >= key })
			if i < len(arr) && arr[i] == key {
				p := netip.PrefixFrom(netip.AddrFrom4([4]byte{byte((key >> 24) & 0xff), byte((key >> 16) & 0xff), byte((key >> 8) & 0xff), byte(key & 0xff)}), L)
				out = append(out, p.String())
			}
		}
		return out
	}
	for L := 0; L <= 128; L++ {
		hi, lo := idx.V6[L][0], idx.V6[L][1]
		if len(hi) == 0 {
			continue
		}
		kt := v6KeyOf(t.As16(), L)
		i := sort.Search(len(hi), func(i int) bool {
			if hi[i] != kt[0] {
				return hi[i] > kt[0]
			}
			return lo[i] >= kt[1]
		})
		if i < len(hi) && hi[i] == kt[0] && lo[i] == kt[1] {
			p := netip.PrefixFrom(addrFromV6Key(kt), L)
			out = append(out, p.Masked().String())
		}
	}
	return out
}

// --- persistence (sorted fixed-size arrays; cheap to load) ---

var (
	idxMu         sync.Mutex
	idxCache      = map[*store.DB]*prefixIndex{}
	idxStampCache = map[*store.DB]string{}
)

func indexStamp(db *store.DB) string {
	var snap, assets string
	_ = db.QueryRow(`SELECT v FROM meta WHERE k='dataset.snapshot_id'`).Scan(&snap)
	_ = db.QueryRow(`SELECT v FROM meta WHERE k='dataset.assets'`).Scan(&assets)
	return snap + "|" + assets
}

func indexPath(db *store.DB) string { return db.Path + ".pfxidx" }

func buildIndex(db *store.DB) (*prefixIndex, error) {
	idx := &prefixIndex{Stamp: indexStamp(db),
		V4: make([][]uint32, 33),
		V6: make([][2][]uint64, 129)}
	rows, err := db.Query(`SELECT value FROM assets WHERE type = 'cidr'`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return nil, err
		}
		p, err := netip.ParsePrefix(v)
		if err != nil {
			continue
		}
		idx.add(p, v)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for L := range idx.V4 {
		sortV4(idx.V4[L])
	}
	for L := range idx.V6 {
		sortV6(idx.V6[L][0], idx.V6[L][1])
	}
	return idx, nil
}

// u32len encodes a slice length as uint32 after an explicit range check
// (gosec G115): index arrays are bounded by MaxRecords at pack-open time,
// but the encoding stays fail-closed on its own.
func u32len(s []uint32) (uint32, error) {
	if int64(len(s)) > int64(^uint32(0)) {
		return 0, fmt.Errorf("index array too long for uint32 encoding: %d", len(s))
	}
	return uint32(len(s)), nil // #nosec G115 -- range-checked above
}

// v6len32 is u32len for the v6 hi/lo key arrays.
func v6len32(s []uint64) (uint32, error) {
	if int64(len(s)) > int64(^uint32(0)) {
		return 0, fmt.Errorf("index array too long for uint32 encoding: %d", len(s))
	}
	return uint32(len(s)), nil // #nosec G115 -- range-checked above
}

func saveIndex(db *store.DB, idx *prefixIndex) error {
	var buf bytes.Buffer
	writeLE := func(v any) error { return binary.Write(&buf, binary.LittleEndian, v) }
	buf.WriteString(idxMagic)
	stampLen := len(idx.Stamp)
	if stampLen > 0xffff {
		return fmt.Errorf("index stamp too long: %d", stampLen)
	}
	sl := uint32(stampLen)
	if err := writeLE(sl); err != nil {
		return err
	}
	buf.WriteString(idx.Stamp)
	for L := 0; L <= 32; L++ {
		n, err := u32len(idx.V4[L])
		if err != nil {
			return err
		}
		if err := writeLE(n); err != nil {
			return err
		}
		for _, k := range idx.V4[L] {
			if err := writeLE(k); err != nil {
				return err
			}
		}
	}
	for L := 0; L <= 128; L++ {
		n, err := v6len32(idx.V6[L][0])
		if err != nil {
			return err
		}
		if err := writeLE(n); err != nil {
			return err
		}
		for _, k := range idx.V6[L][0] {
			if err := writeLE(k); err != nil {
				return err
			}
		}
		for _, k := range idx.V6[L][1] {
			if err := writeLE(k); err != nil {
				return err
			}
		}
	}
	tmp := indexPath(db) + ".tmp"
	if err := os.WriteFile(tmp, buf.Bytes(), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, indexPath(db))
}

func loadIndex(db *store.DB) (*prefixIndex, error) {
	b, err := os.ReadFile(indexPath(db))
	if err != nil {
		return nil, err
	}
	r := bytes.NewReader(b)
	magic := make([]byte, len(idxMagic))
	if _, err := r.Read(magic); err != nil || !bytes.Equal(magic, []byte(idxMagic)) {
		return nil, fmt.Errorf("bad index magic")
	}
	var sl uint32
	if err := binary.Read(r, binary.LittleEndian, &sl); err != nil || sl > 4096 {
		return nil, fmt.Errorf("bad stamp length")
	}
	stamp := make([]byte, sl)
	if _, err := r.Read(stamp); err != nil {
		return nil, err
	}
	idx := &prefixIndex{Stamp: string(stamp),
		V4: make([][]uint32, 33),
		V6: make([][2][]uint64, 129)}
	// fast decode: binary.Read is reflection-based and measured ~500ms per
	// invocation at this size — decode directly from the byte buffer with
	// fixed-width LittleEndian conversions instead.
	buf, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	o := 0
	readN := func() (uint32, error) {
		if o+4 > len(buf) {
			return 0, fmt.Errorf("truncated index")
		}
		n := binary.LittleEndian.Uint32(buf[o:])
		o += 4
		return n, nil
	}
	for L := 0; L <= 32; L++ {
		n, err := readN()
		if err != nil {
			return nil, err
		}
		if o+int(n)*4 > len(buf) {
			return nil, fmt.Errorf("truncated index v4/%d", L)
		}
		arr := make([]uint32, n)
		for i := range arr {
			arr[i] = binary.LittleEndian.Uint32(buf[o+4*i : o+4*i+4])
		}
		o += int(n) * 4
		idx.V4[L] = arr
	}
	for L := 0; L <= 128; L++ {
		n, err := readN()
		if err != nil {
			return nil, err
		}
		if o+int(n)*16 > len(buf) {
			return nil, fmt.Errorf("truncated index v6/%d", L)
		}
		hi := make([]uint64, n)
		lo := make([]uint64, n)
		for i := 0; i < int(n); i++ {
			hi[i] = binary.LittleEndian.Uint64(buf[o+8*i : o+8*i+8])
			lo[i] = binary.LittleEndian.Uint64(buf[o+8*int(n)+8*i : o+8*int(n)+8*i+8])
		}
		o += int(n) * 16
		idx.V6[L] = [2][]uint64{hi, lo}
	}
	return idx, nil
}

// containingPrefixesCached resolves containment targets via the persistent
// index: load when the stamp matches, rebuild+save otherwise, and fall back
// to the brute-force scan when the index cannot be produced (fail-open to
// correct-but-slower behavior, never to wrong results).
func containingPrefixesCached(db *store.DB, targets []netip.Addr) ([]string, error) {
	idxMu.Lock()
	defer idxMu.Unlock()
	want := indexStamp(db)
	debug := os.Getenv("GSEER_DEBUG_TIMING") != ""
	var t0, t1 time.Time
	if debug {
		t0 = time.Now()
	}
	if idxCache[db] == nil || idxStampCache[db] != want {
		idx, err := loadIndex(db)
		if err != nil || idx.Stamp != want {
			idx, err = buildIndex(db)
			if err != nil {
				return containingPrefixes(db, targets)
			}
			if serr := saveIndex(db, idx); serr != nil {
				// persistence is an optimization; keep the in-memory index
				_ = serr
			}
		}
		idxCache[db] = idx
		idxStampCache[db] = want
		if debug {
			fmt.Fprintf(os.Stderr, "timing: index ready (stamp ok, load/build+save) in %s\n", time.Since(t0))
		}
	}
	idx := idxCache[db]
	var out []string
	seen := map[string]bool{}
	for _, t := range targets {
		for _, v := range idx.lookup(t) {
			if !seen[v] {
				seen[v] = true
				out = append(out, v)
			}
		}
	}
	if debug {
		t1 = time.Now()
		fmt.Fprintf(os.Stderr, "timing: %d lookup target(s) in %s\n", len(targets), t1.Sub(t0))
	}
	return out, nil
}

// resetIndexCache drops the per-process memoization (test hook).
func resetIndexCache() {
	idxCache = map[*store.DB]*prefixIndex{}
	idxStampCache = map[*store.DB]string{}
}
