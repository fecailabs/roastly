package pool

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/fecailabs/roastly/internal/roast"
)

type Stats struct {
	Attempted  int
	Found      int
	Valid      int
	Unknown    int
	Errors     int
	StopReason string
}

func (s *Stats) Findings() int {
	return s.Found + s.Valid
}

type Options struct {
	Workers     int
	Delay       time.Duration
	Safe        int
	StopOnError bool
}

func Run(items []string, opts Options, fn func(string) roast.Result, report func(roast.Result)) Stats {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(sigs)
	go func() {
		select {
		case <-sigs:
			cancel()
		case <-ctx.Done():
		}
	}()
	var mu sync.Mutex
	stats := Stats{}
	stop := make(chan struct{})
	var stopOnce sync.Once
	stopNow := func(reason string) {
		if stats.StopReason == "" {
			stats.StopReason = reason
		}
		stopOnce.Do(func() { close(stop) })
	}
	work := make(chan string)
	var wg sync.WaitGroup
	for i := 0; i < opts.Workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-ctx.Done():
					return
				case <-stop:
					return
				case item, ok := <-work:
					if !ok {
						return
					}
					if opts.Delay > 0 {
						time.Sleep(opts.Delay)
					}
					res := fn(item)
					mu.Lock()
					stats.Attempted++
					stopReason := classify(&stats, res.Status, opts)
					if stopReason != "" {
						stopNow(stopReason)
					}
					mu.Unlock()
					report(res)
				}
			}
		}()
	}
	go func() {
		defer close(work)
		for _, item := range items {
			select {
			case <-ctx.Done():
				return
			case <-stop:
				return
			case work <- item:
			}
		}
	}()
	wg.Wait()
	return stats
}

func classify(stats *Stats, status string, opts Options) string {
	switch status {
	case roast.StatusRoastable:
		stats.Found++
	case roast.StatusValid:
		stats.Valid++
	case roast.StatusUnknown, roast.StatusDisabled, roast.StatusSPNUnknown:
		stats.Unknown++
	case roast.StatusError, roast.StatusBadPassword:
		stats.Errors++
	}
	if opts.Safe > 0 && stats.Findings() >= opts.Safe {
		return fmt.Sprintf("safe limit reached (%d findings)", opts.Safe)
	}
	if opts.StopOnError && stats.Errors > 0 {
		return "transport error, aborting (use --continue to keep going)"
	}
	return ""
}
