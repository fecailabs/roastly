package pool

import (
	"sync"
	"testing"
	"time"

	"github.com/fecailabs/roastly/internal/roast"
)

type collector struct {
	mu      sync.Mutex
	results []roast.Result
}

func (c *collector) fn(item string) roast.Result {
	res := roast.Result{Mode: "test", User: item, Status: item}
	c.mu.Lock()
	c.results = append(c.results, res)
	c.mu.Unlock()
	return res
}

func (c *collector) all() []roast.Result {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.results
}

func TestRunCollectsStats(t *testing.T) {
	items := []string{"valid", "unknown", "roastable", "disabled", "error"}
	var got collector
	stats := Run(items, Options{Workers: 4}, got.fn, func(roast.Result) {})
	if stats.Attempted != 5 || stats.Valid != 1 || stats.Found != 1 || stats.Unknown != 2 || stats.Errors != 1 {
		t.Fatalf("stats = %+v", stats)
	}
	if stats.StopReason != "" {
		t.Fatalf("stop reason = %q", stats.StopReason)
	}
	if len(got.all()) != 5 {
		t.Fatalf("reported %d results", len(got.all()))
	}
}

func TestRunSafeStopsAfterFindings(t *testing.T) {
	items := []string{"roastable", "valid", "unknown", "unknown", "unknown"}
	var got collector
	stats := Run(items, Options{Workers: 1, Safe: 1}, got.fn, func(roast.Result) {})
	if stats.Findings() != 1 {
		t.Fatalf("findings = %+v", stats)
	}
	if stats.Attempted != 1 {
		t.Fatalf("attempted = %d, want stop right after first finding", stats.Attempted)
	}
	if stats.StopReason == "" {
		t.Fatalf("stop reason empty")
	}
}

func TestRunStopOnError(t *testing.T) {
	items := []string{"error", "unknown", "unknown"}
	var got collector
	stats := Run(items, Options{Workers: 1, StopOnError: true}, got.fn, func(roast.Result) {})
	if stats.Attempted != 1 || stats.Errors != 1 {
		t.Fatalf("stats = %+v", stats)
	}
	stats = Run(items, Options{Workers: 1, StopOnError: false}, got.fn, func(roast.Result) {})
	if stats.Attempted != 3 {
		t.Fatalf("continue mode attempted = %d", stats.Attempted)
	}
}

func TestRunHonoursDelay(t *testing.T) {
	items := []string{"valid", "valid", "valid", "valid"}
	var got collector
	start := time.Now()
	Run(items, Options{Workers: 1, Delay: 10 * time.Millisecond}, got.fn, func(roast.Result) {})
	if elapsed := time.Since(start); elapsed < 30*time.Millisecond {
		t.Fatalf("delay not applied, elapsed %v", elapsed)
	}
}
