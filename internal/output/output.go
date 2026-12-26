package output

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sync"

	"github.com/fecailabs/roastly/internal/roast"
)

const (
	colorGreen  = "\x1b[32m"
	colorYellow = "\x1b[33m"
	colorRed    = "\x1b[31m"
	colorReset  = "\x1b[0m"
)

type Summary struct {
	Mode      string `json:"mode"`
	Attempted int    `json:"attempted"`
	Found     int    `json:"found"`
	Valid     int    `json:"valid"`
	Unknown   int    `json:"unknown"`
	Errors    int    `json:"errors"`
}

type envelope struct {
	Tool    string         `json:"tool"`
	Version string         `json:"version"`
	Results []roast.Result `json:"results"`
	Summary Summary        `json:"summary"`
}

type Writer struct {
	mu       sync.Mutex
	target   io.Writer
	messages io.Writer
	json     bool
	quiet    bool
	color    bool
	version  string
	results  []roast.Result
	file     *os.File
}

func New(jsonMode, quiet, color bool, path, version string, stdout, stderr io.Writer) (*Writer, error) {
	w := &Writer{
		target:   stdout,
		messages: stderr,
		json:     jsonMode,
		quiet:    quiet,
		color:    color,
		version:  version,
	}
	if path != "" {
		f, err := os.Create(path)
		if err != nil {
			return nil, fmt.Errorf("output: cannot create %s: %w", path, err)
		}
		w.target = f
		w.file = f
	}
	return w, nil
}

func (w *Writer) Result(r roast.Result) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.json {
		w.results = append(w.results, r)
		return
	}
	if r.Hash != "" {
		fmt.Fprintln(w.target, r.Hash)
		return
	}
	fmt.Fprintln(w.target, w.decorate(r))
}

func (w *Writer) decorate(r roast.Result) string {
	line := fmt.Sprintf("%s@%s", r.User, r.Realm)
	if r.SPN != "" {
		line += " " + r.SPN
	}
	line += " " + r.Status
	if r.Detail != "" {
		line += " (" + r.Detail + ")"
	}
	if !w.color {
		return line
	}
	switch r.Status {
	case roast.StatusRoastable, roast.StatusValid:
		return colorGreen + "[+] " + line + colorReset
	case roast.StatusUnknown, roast.StatusDisabled, roast.StatusSPNUnknown, roast.StatusBadPassword:
		return colorYellow + "[-] " + line + colorReset
	}
	return colorRed + "[!] " + line + colorReset
}

func (w *Writer) Message(format string, a ...any) {
	if w.quiet {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	fmt.Fprintf(w.messages, format+"\n", a...)
}

func (w *Writer) Finish(summary Summary) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.json {
		if w.results == nil {
			w.results = []roast.Result{}
		}
		env := envelope{Tool: "roastly", Version: w.version, Results: w.results, Summary: summary}
		data, err := json.MarshalIndent(env, "", "  ")
		if err != nil {
			return fmt.Errorf("output: marshal json: %w", err)
		}
		fmt.Fprintln(w.target, string(data))
	}
	if w.file != nil {
		return w.file.Close()
	}
	return nil
}
