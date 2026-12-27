package spend

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type fixedPrices struct{}

func (fixedPrices) Table(context.Context, time.Time) *PriceTable {
	return &PriceTable{rates: map[string]Rate{}, Source: "none"}
}

// TestSpendRecordsVectors runs the whole Claude aggregation (file walk, mtime
// prefilter, de-duplication, windows) over compat/vectors/spend_records.json,
// the file the js and py suites read too.
func TestSpendRecordsVectors(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(filepath.Dir(findSpendPricing(t)), "spend_records.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Timezone string `json:"timezone"`
		Cases    []struct {
			Note    string `json:"note"`
			NowUnix int64  `json:"now_unix"`
			Files   map[string]struct {
				MtimeUnix int64    `json:"mtime_unix"`
				Lines     []string `json:"lines"`
			} `json:"files"`
			Expected struct {
				Today  uint64       `json:"today_tokens"`
				Week   uint64       `json:"week_tokens"`
				Month  uint64       `json:"month_tokens"`
				Models []ModelSpend `json:"models"`
			} `json:"expected"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.Cases) == 0 {
		t.Fatal("no cases")
	}
	loc, err := time.LoadLocation(v.Timezone)
	if err != nil {
		t.Skipf("no tzdata: %v", err)
	}
	for _, c := range v.Cases {
		t.Run(c.Note, func(t *testing.T) {
			root := t.TempDir()
			for name, f := range c.Files {
				p := filepath.Join(root, name)
				if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
					t.Fatal(err)
				}
				body := ""
				for _, l := range f.Lines {
					body += l + "\n"
				}
				if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
					t.Fatal(err)
				}
				if f.MtimeUnix != 0 {
					mt := time.Unix(f.MtimeUnix, 0)
					if err := os.Chtimes(p, mt, mt); err != nil {
						t.Fatal(err)
					}
				}
			}
			ps := &providerSpend{
				root:  root,
				match: func(n string) bool { return filepath.Ext(n) == ".jsonl" },
				parse: claudeRecords, hasSub: func() bool { return false },
				pricing: fixedPrices{}, fileCache: newFileRecordCache(),
			}
			now := time.Unix(c.NowUnix, 0).In(loc)
			// Twice: the second pass is served from the per-file cache.
			for pass := 1; pass <= 2; pass++ {
				s, err := ps.Fetch(context.Background(), now)
				if err != nil {
					t.Fatal(err)
				}
				if s.TodayTokens != c.Expected.Today || s.WeekTokens != c.Expected.Week || s.MonthTokens != c.Expected.Month {
					t.Errorf("pass %d: today/week/month = %d/%d/%d, want %d/%d/%d", pass,
						s.TodayTokens, s.WeekTokens, s.MonthTokens, c.Expected.Today, c.Expected.Week, c.Expected.Month)
				}
				if len(s.Models) != len(c.Expected.Models) {
					t.Fatalf("pass %d: models = %+v", pass, s.Models)
				}
				for i, w := range c.Expected.Models {
					g := s.Models[i]
					g.Label, g.USD = "", 0
					if g != w {
						t.Errorf("pass %d: model row = %+v, want %+v", pass, g, w)
					}
				}
			}
		})
	}
}
