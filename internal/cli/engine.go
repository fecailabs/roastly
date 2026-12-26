package cli

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/fecailabs/roastly/internal/banner"
	"github.com/fecailabs/roastly/internal/kdc"
	"github.com/fecailabs/roastly/internal/output"
	"github.com/fecailabs/roastly/internal/roast"
)

type engine struct {
	cfg  *Config
	out  *output.Writer
	host string
	port int

	mu      sync.Mutex
	attempt int
	found   int
	valid   int
	unknown int
	errors  int
	stopMsg string
	stopCh  chan struct{}
	stopped sync.Once
}

func (e *engine) stopChan() chan struct{} {
	if e.stopCh == nil {
		e.stopCh = make(chan struct{})
	}
	return e.stopCh
}

func execute(cfg *Config, stdout, stderr io.Writer) int {
	color := !cfg.NoColor && isTerminal(stderr)
	if !cfg.Quiet {
		banner.Print(stderr, color)
		fmt.Fprintln(stderr)
	}
	out, err := output.New(cfg.JSON, cfg.Quiet, color, cfg.Out, banner.Version, stdout, stderr)
	if err != nil {
		fmt.Fprintf(stderr, "roastly: %v\n", err)
		return 1
	}
	host, port, err := kdc.SplitHostPort(cfg.DC)
	if err != nil {
		out.Message("roastly: %v", err)
		return 1
	}
	eng := &engine{cfg: cfg, out: out, host: host, port: port}
	code := eng.run()
	if err := out.Finish(eng.summary()); err != nil {
		fmt.Fprintf(stderr, "roastly: %v\n", err)
		return 1
	}
	return code
}

func (e *engine) summary() output.Summary {
	e.mu.Lock()
	defer e.mu.Unlock()
	return output.Summary{
		Mode:      e.cfg.Mode,
		Attempted: e.attempt,
		Found:     e.found,
		Valid:     e.valid,
		Unknown:   e.unknown,
		Errors:    e.errors,
	}
}

func (e *engine) findings() int {
	return e.found + e.valid
}

func (e *engine) record(res roast.Result) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.attempt++
	switch res.Status {
	case roast.StatusRoastable:
		e.found++
	case roast.StatusValid:
		e.valid++
	case roast.StatusUnknown, roast.StatusDisabled, roast.StatusSPNUnknown:
		e.unknown++
	case roast.StatusError, roast.StatusBadPassword:
		e.errors++
	}
	if e.stopMsg != "" {
		return
	}
	if e.cfg.Safe > 0 && e.findings() >= e.cfg.Safe {
		e.stopMsg = fmt.Sprintf("safe limit reached (%d findings)", e.cfg.Safe)
		e.stopped.Do(func() { close(e.stopChan()) })
		return
	}
	if !e.cfg.KeepGoing && e.errors > 0 {
		e.stopMsg = "transport error, aborting (use --continue to keep going)"
		e.stopped.Do(func() { close(e.stopChan()) })
	}
}

func (e *engine) run() int {
	switch e.cfg.Mode {
	case "userenum", "asrep":
		users, err := readLines(e.cfg.UserFile)
		if err != nil {
			e.out.Message("roastly: %v", err)
			return 2
		}
		if len(users) == 0 {
			e.out.Message("roastly: username list %s is empty", e.cfg.UserFile)
			return 2
		}
		e.out.Message("mode %s targeting %s via %s:%d (%d user(s), %d worker(s))",
			e.cfg.Mode, e.cfg.Realm, e.host, e.port, len(users), e.cfg.Concurrency)
		return e.runList(users, e.checkUser)
	case "kerberoast":
		spns, err := e.spnTargets()
		if err != nil {
			e.out.Message("roastly: %v", err)
			return 2
		}
		return e.runKerberoast(spns)
	}
	return 2
}

func (e *engine) spnTargets() ([]string, error) {
	var spns []string
	if e.cfg.SPNFile != "" {
		loaded, err := readLines(e.cfg.SPNFile)
		if err != nil {
			return nil, err
		}
		spns = append(spns, loaded...)
	}
	spns = append(spns, e.cfg.SPNs...)
	if len(spns) == 0 {
		return nil, fmt.Errorf("spn list is empty")
	}
	return spns, nil
}

func (e *engine) runList(items []string, fn func(string) roast.Result) int {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(sigs)
	go func() {
		select {
		case <-sigs:
			e.out.Message("signal received, draining in-flight work")
			cancel()
		case <-ctx.Done():
		}
	}()
	work := make(chan string)
	var wg sync.WaitGroup
	stop := e.stopChan()
	for i := 0; i < e.cfg.Concurrency; i++ {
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
					if e.cfg.DelayMS > 0 {
						time.Sleep(time.Duration(e.cfg.DelayMS) * time.Millisecond)
					}
					res := fn(item)
					e.record(res)
					e.out.Result(res)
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
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.stopMsg != "" {
		e.out.Message("%s after %d attempt(s)", e.stopMsg, e.attempt)
	}
	if e.errors > 0 {
		return 1
	}
	return 0
}

func (e *engine) exchange(msg []byte) ([]byte, error) {
	return kdc.Options{Host: e.host, Port: e.port, Timeout: time.Duration(e.cfg.TimeoutMS) * time.Millisecond, Mode: "auto"}.Exchange(msg)
}

func readLines(path string) ([]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("cannot read %s: %w", path, err)
	}
	var lines []string
	start := 0
	for i := 0; i <= len(data); i++ {
		if i == len(data) || data[i] == '\n' {
			line := string(data[start:i])
			line = trim(line)
			if line != "" && line[0] != '#' {
				lines = append(lines, line)
			}
			start = i + 1
		}
	}
	return lines, nil
}

func trim(s string) string {
	for len(s) > 0 && (s[0] == ' ' || s[0] == '\t' || s[0] == '\r') {
		s = s[1:]
	}
	for len(s) > 0 && (s[len(s)-1] == ' ' || s[len(s)-1] == '\t' || s[len(s)-1] == '\r') {
		s = s[:len(s)-1]
	}
	return s
}
