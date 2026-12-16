// Package output renders human and machine-readable results.
package output

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/Lutfifakee-Project/gseer/internal/doctor"
	"github.com/Lutfifakee-Project/gseer/internal/engine"
)

// PrintResult renders a search result as a table (default) or JSON.
func PrintResult(r *engine.Result, asJSON bool) error {
	if asJSON {
		b, err := json.MarshalIndent(r, "", "  ")
		if err != nil {
			return err
		}
		fmt.Println(string(b))
		return nil
	}
	fmt.Printf("query: %s\n", r.Query)
	fmt.Printf("dataset: snapshot %s (v%s, newest observation %s)\n",
		r.Dataset.Snapshot, r.Dataset.Version, r.Dataset.NewestObs)
	fmt.Printf("total matches: %d (showing %d, offset %d, %.1f ms)\n\n",
		r.Total, len(r.Results), r.Offset, r.DurationMS)
	if len(r.Results) == 0 && r.History == nil {
		fmt.Println("no results")
		return nil
	}
	fmt.Println("TYPE     VALUE                                LAST SEEN           STATUS  COUNTRY  SOURCES")
	for _, it := range r.Results {
		status := "active"
		if !it.Active {
			status = "stale"
		}
		fmt.Printf("%-8s %-36s %-19s %-7s %-8s %s\n",
			it.Type, truncate(it.Value, 36), it.LastSeen, status, it.Country, strings.Join(it.Sources, ","))
		if len(it.Attrs) > 0 {
			keys := sortedKeys(it.Attrs)
			var parts []string
			for _, k := range keys {
				parts = append(parts, fmt.Sprintf("%s=%v", k, it.Attrs[k]))
			}
			fmt.Printf("         ↳ %s\n", truncate(strings.Join(parts, "; "), 100))
		}
	}
	if r.History != nil {
		fmt.Printf("\nobservation history (%d entries):\n", len(r.History))
		for _, h := range r.History {
			fmt.Printf("  %s  %-19s  %-24s  %-8s  %s\n",
				h.AssetValue, h.ObservedAt, h.Source, h.SourceKind, h.SourceRef)
		}
	}
	return nil
}

// PrintDoctor renders the doctor report.
func PrintDoctor(rep *doctor.Report, asJSON bool) error {
	if asJSON {
		b, err := json.MarshalIndent(rep, "", "  ")
		if err != nil {
			return err
		}
		fmt.Println(string(b))
		return nil
	}
	fmt.Println("GSEER doctor")
	fmt.Println("binary: " + rep.Binary)
	fmt.Println("home:   " + rep.Home)
	fmt.Println()
	for _, c := range rep.Checks {
		fmt.Printf("  [%-4s] %-24s %s", c.Status, c.ID, c.Summary)
		if c.Detail != "" {
			fmt.Printf(" — %s", oneLine(c.Detail))
		}
		fmt.Println()
	}
	fmt.Println()
	fmt.Printf("result: %d failure(s), %d warning(s) → %s\n",
		rep.Failures, rep.Warnings, healthWord(rep.Healthy))
	return nil
}

// PrintUpdate renders the updater result.
func PrintUpdate(res any, asJSON bool) error {
	if asJSON {
		b, err := json.MarshalIndent(res, "", "  ")
		if err != nil {
			return err
		}
		fmt.Println(string(b))
		return nil
	}
	b, err := json.MarshalIndent(res, "", "  ")
	if err != nil {
		return err
	}
	fmt.Println(string(b))
	return nil
}

// PrintSetup renders the setup result.
func PrintSetup(res any, asJSON bool) error { return PrintUpdate(res, asJSON) }

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	if n > 3 {
		return s[:n-1] + "…"
	}
	return s[:n]
}

func oneLine(s string) string { return strings.ReplaceAll(strings.TrimSpace(s), "\n", " | ") }

func healthWord(ok bool) string {
	if ok {
		return "HEALTHY"
	}
	return "PROBLEMS FOUND"
}

func sortedKeys(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	// simple insertion sort keeps this dependency-free and deterministic
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j] < out[j-1]; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}

var _ = time.Now
