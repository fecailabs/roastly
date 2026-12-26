package output

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/fecailabs/roastly/internal/roast"
)

func TestTextModeEmitsHashLines(t *testing.T) {
	var out, msgs bytes.Buffer
	w, err := New(false, false, false, "", "test", &out, &msgs)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	w.Result(roast.Result{Mode: "asrep", User: "carol", Realm: "R", Status: roast.StatusRoastable, Hash: "$krb5asrep$23$carol@R:aa$bb"})
	w.Result(roast.Result{Mode: "asrep", User: "bob", Realm: "R", Status: roast.StatusUnknown, Detail: "PRINCIPAL_UNKNOWN"})
	if err := w.Finish(Summary{Mode: "asrep"}); err != nil {
		t.Fatalf("Finish: %v", err)
	}
	lines := out.String()
	if !bytes.Contains([]byte(lines), []byte("$krb5asrep$23$carol@R:aa$bb")) {
		t.Fatalf("hash line missing: %q", lines)
	}
	if !bytes.Contains([]byte(lines), []byte("bob@R unknown (PRINCIPAL_UNKNOWN)")) {
		t.Fatalf("status line missing: %q", lines)
	}
	if msgs.Len() != 0 {
		t.Errorf("messages should be empty, got %q", msgs.String())
	}
}

func TestJSONModeEnvelope(t *testing.T) {
	var out, msgs bytes.Buffer
	w, err := New(true, false, false, "", "9.9.9", &out, &msgs)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	w.Result(roast.Result{Mode: "userenum", User: "alice", Realm: "R", Status: roast.StatusValid, Detail: "PREAUTH_REQUIRED"})
	if err := w.Finish(Summary{Mode: "userenum", Attempted: 1, Valid: 1}); err != nil {
		t.Fatalf("Finish: %v", err)
	}
	var env map[string]any
	if err := json.Unmarshal(out.Bytes(), &env); err != nil {
		t.Fatalf("json: %v", err)
	}
	if env["tool"] != "roastly" || env["version"] != "9.9.9" {
		t.Fatalf("envelope header = %v", env)
	}
	results, ok := env["results"].([]any)
	if !ok || len(results) != 1 {
		t.Fatalf("results = %v", env["results"])
	}
	first := results[0].(map[string]any)
	if first["user"] != "alice" || first["status"] != "valid" {
		t.Fatalf("result = %v", first)
	}
	summary := env["summary"].(map[string]any)
	if summary["attempted"] != float64(1) || summary["mode"] != "userenum" {
		t.Fatalf("summary = %v", summary)
	}
}

func TestFileTarget(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hashes.txt")
	var out, msgs bytes.Buffer
	w, err := New(false, true, false, path, "test", &out, &msgs)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	w.Result(roast.Result{Mode: "asrep", User: "carol", Realm: "R", Status: roast.StatusRoastable, Hash: "$krb5asrep$23$carol@R:cc$dd"})
	if err := w.Finish(Summary{Mode: "asrep"}); err != nil {
		t.Fatalf("Finish: %v", err)
	}
	if out.Len() != 0 {
		t.Errorf("stdout should be empty when -o is used, got %q", out.String())
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read file: %v", err)
	}
	if !bytes.Contains(data, []byte("$krb5asrep$23$carol@R:cc$dd")) {
		t.Fatalf("file = %q", data)
	}
}

func TestQuietSuppressesMessages(t *testing.T) {
	var out, msgs bytes.Buffer
	w, err := New(false, true, false, "", "test", &out, &msgs)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	w.Message("visible %d", 1)
	if msgs.Len() != 0 {
		t.Errorf("quiet mode wrote %q", msgs.String())
	}
}

func TestColorMarkers(t *testing.T) {
	var out, errs bytes.Buffer
	w, _ := New(false, false, true, "", "test", &out, &errs)
	w.Result(roast.Result{Mode: "m", User: "u", Realm: "r", Status: roast.StatusValid})
	if !bytes.Contains(out.Bytes(), []byte("[+]")) {
		t.Errorf("colored marker missing: %q", out.String())
	}
}
