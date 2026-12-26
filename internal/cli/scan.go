package cli

import (
	"fmt"
	"io"
	"os"
	"time"

	"github.com/fecailabs/roastly/internal/audit"
	"github.com/fecailabs/roastly/internal/banner"
	"github.com/fecailabs/roastly/internal/output"
)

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
	aud, err := audit.New(audit.Options{
		Mode:      cfg.Mode,
		Realm:     cfg.Realm,
		DC:        cfg.DC,
		Etype:     cfg.Etype,
		User:      cfg.User,
		Password:  cfg.Password,
		Workers:   cfg.Concurrency,
		Timeout:   time.Duration(cfg.TimeoutMS) * time.Millisecond,
		Delay:     time.Duration(cfg.DelayMS) * time.Millisecond,
		Safe:      cfg.Safe,
		KeepGoing: cfg.KeepGoing,
	})
	if err != nil {
		out.Message("roastly: %v", err)
		return 1
	}
	var summary output.Summary
	switch cfg.Mode {
	case "userenum", "asrep":
		users, err := readLines(cfg.UserFile)
		if err != nil {
			out.Message("roastly: %v", err)
			return 2
		}
		if len(users) == 0 {
			out.Message("roastly: username list %s is empty", cfg.UserFile)
			return 2
		}
		summary = aud.ScanUsers(users, out)
	case "kerberoast":
		spns, err := spnTargets(cfg)
		if err != nil {
			out.Message("roastly: %v", err)
			return 2
		}
		summary = aud.ServiceTickets(cfg.User, cfg.Password, spns, out)
	}
	if err := out.Finish(summary); err != nil {
		fmt.Fprintf(stderr, "roastly: %v\n", err)
		return 1
	}
	if summary.Errors > 0 {
		return 1
	}
	return 0
}

func spnTargets(cfg *Config) ([]string, error) {
	var spns []string
	if cfg.SPNFile != "" {
		loaded, err := readLines(cfg.SPNFile)
		if err != nil {
			return nil, err
		}
		spns = append(spns, loaded...)
	}
	spns = append(spns, cfg.SPNs...)
	if len(spns) == 0 {
		return nil, fmt.Errorf("spn list is empty")
	}
	return spns, nil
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
			line := trimSpace(string(data[start:i]))
			if line != "" && line[0] != '#' {
				lines = append(lines, line)
			}
			start = i + 1
		}
	}
	return lines, nil
}

func trimSpace(s string) string {
	for len(s) > 0 && (s[0] == ' ' || s[0] == '\t' || s[0] == '\r') {
		s = s[1:]
	}
	for len(s) > 0 && (s[len(s)-1] == ' ' || s[len(s)-1] == '\t' || s[len(s)-1] == '\r') {
		s = s[:len(s)-1]
	}
	return s
}
