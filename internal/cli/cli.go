package cli

import (
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/fecailabs/roastly/internal/banner"
)

type Config struct {
	Mode        string
	Realm       string
	DC          string
	UserFile    string
	User        string
	Password    string
	SPNFile     string
	SPNs        []string
	Etype       string
	Concurrency int
	TimeoutMS   int
	DelayMS     int
	Safe        int
	KeepGoing   bool
	JSON        bool
	Out         string
	Quiet       bool
	NoColor     bool
	Version     bool
}

func Run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stdout)
		return 0
	}
	switch args[0] {
	case "-version", "--version":
		fmt.Fprintf(stdout, "roastly %s\n", banner.Version)
		return 0
	case "-h", "--help", "help":
		usage(stdout)
		return 0
	}
	cfg := &Config{Mode: args[0]}
	switch cfg.Mode {
	case "asrep", "userenum", "kerberoast":
	default:
		fmt.Fprintf(stderr, "roastly: unknown command %q\n\n", cfg.Mode)
		usage(stderr)
		return 2
	}
	fs := flag.NewFlagSet("roastly "+cfg.Mode, flag.ContinueOnError)
	fs.SetOutput(stderr)
	bind(fs, cfg)
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	cfg.SPNs = append(cfg.SPNs, fs.Args()...)
	if err := cfg.validate(); err != nil {
		fmt.Fprintf(stderr, "roastly: %v\n", err)
		return 2
	}
	return execute(cfg, stdout, stderr)
}

func bind(fs *flag.FlagSet, cfg *Config) {
	fs.StringVar(&cfg.Realm, "d", "", "target Kerberos realm, e.g. corp.local")
	fs.StringVar(&cfg.DC, "dc", "", "domain controller host or host:port")
	fs.StringVar(&cfg.UserFile, "U", "", "username list file, one entry per line")
	fs.StringVar(&cfg.User, "u", "", "username for kerberoast")
	fs.StringVar(&cfg.Password, "p", "", "password for kerberoast")
	fs.StringVar(&cfg.SPNFile, "S", "", "SPN list file, one entry per line")
	fs.StringVar(&cfg.Etype, "e", "rc4", "requested encryption type: rc4 or aes256")
	fs.IntVar(&cfg.Concurrency, "c", 8, "parallel workers")
	fs.IntVar(&cfg.TimeoutMS, "t", 5000, "per-request timeout in milliseconds")
	fs.IntVar(&cfg.DelayMS, "delay", 0, "delay between requests per worker in milliseconds")
	fs.IntVar(&cfg.Safe, "safe", 0, "stop after N findings, 0 disables")
	fs.BoolVar(&cfg.KeepGoing, "continue", false, "keep running after transport errors")
	fs.BoolVar(&cfg.JSON, "json", false, "emit one JSON document instead of text lines")
	fs.StringVar(&cfg.Out, "o", "", "write results to file instead of stdout")
	fs.BoolVar(&cfg.Quiet, "q", false, "suppress banner and progress messages")
	fs.BoolVar(&cfg.NoColor, "nc", false, "disable ANSI colours")
}

func (c *Config) validate() error {
	if c.Realm == "" {
		return fmt.Errorf("missing target realm (-d)")
	}
	if c.DC == "" {
		return fmt.Errorf("missing domain controller (--dc)")
	}
	switch c.Etype {
	case "rc4":
	case "aes256":
		return fmt.Errorf("aes256 key derivation is not implemented in v0.1.0: pre-authentication is rc4-encrypted, so modern domains with rc4 disabled will reject it; use -e rc4")
	default:
		return fmt.Errorf("unsupported etype %q, use rc4 or aes256", c.Etype)
	}
	if c.Concurrency < 1 {
		return fmt.Errorf("concurrency must be at least 1")
	}
	if c.TimeoutMS <= 0 {
		return fmt.Errorf("timeout must be positive")
	}
	if c.DelayMS < 0 || c.Safe < 0 {
		return fmt.Errorf("negative --delay or --safe values")
	}
	switch c.Mode {
	case "userenum", "asrep":
		if c.UserFile == "" {
			return fmt.Errorf("%s needs a username list (-U)", c.Mode)
		}
	case "kerberoast":
		if c.User == "" || c.Password == "" {
			return fmt.Errorf("kerberoast needs -u and -p")
		}
		if c.SPNFile == "" && len(c.SPNs) == 0 {
			return fmt.Errorf("kerberoast needs -S or positional SPN arguments")
		}
	}
	return nil
}

func usage(w io.Writer) {
	fmt.Fprint(w, `roastly `+banner.Version+` - Kerberoasting and AS-REP roast auditor

Usage:
  roastly <mode> [flags]

Modes:
  userenum    enumerate valid accounts without pre-authentication
  asrep       harvest AS-REPs from accounts with pre-authentication disabled
  kerberoast  request service tickets with a password-authenticated TGT

Flags:
  -d realm          target Kerberos realm (required)
  --dc host[:port]  domain controller (default port 88)
  -U file           username list, one per line (userenum, asrep)
  -u user           username (kerberoast)
  -p pass           password (kerberoast)
  -S file           SPN list, one per line (kerberoast); trailing arguments are extra SPNs
  -e rc4|aes256     requested encryption type (default rc4)
  -c n              parallel workers (default 8)
  -t duration       per-request timeout (default 5s)
  --delay duration  delay between requests per worker (default 0s)
  --safe n          stop after n findings (0 disables, default 0)
  --continue        keep running after transport errors
  --json            emit one JSON document with results and summary
  -o file           write results to file instead of stdout
  -q                suppress banner and progress messages
  -nc               disable ANSI colours
  -version          print version and exit

Examples:
  roastly userenum -d corp.local --dc dc01.corp.local -U users.txt
  roastly asrep -d corp.local --dc dc01.corp.local -U users.txt -o asrep.txt
  roastly kerberoast -d corp.local --dc dc01.corp.local -u alice -p 'S3cret!' -S spns.txt
`)
}

func isTerminal(f io.Writer) bool {
	file, ok := f.(*os.File)
	if !ok {
		return false
	}
	info, err := file.Stat()
	if err != nil {
		return false
	}
	return info.Mode()&os.ModeCharDevice != 0
}
