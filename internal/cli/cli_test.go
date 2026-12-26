package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fecailabs/roastly/internal/fakekdc"
)

const testRealm = "ROAST.LAB"

const asrepHashLine = "$krb5asrep$23$carol@ROAST.LAB:" +
	"a0a1a2a3a4a5a6a7a8a9aaabacadaeaf" + "$" +
	"c0c1c2c3c4c5c6c7c8c9cacbcccdcecf"

const tgsHashLine = "$krb5tgs$23$*alice$ROAST.LAB$cifs/host1.roast.lab$*" +
	"909192939495969798999a9b9c9d9e9f" + "$" +
	"b0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7"

func startFake(t *testing.T) string {
	t.Helper()
	users := map[string]string{
		"alice": fakekdc.KindPreauth,
		"carol": fakekdc.KindNoPre,
		"dave":  fakekdc.KindDisabled,
	}
	passwords := map[string]string{"alice": "password123"}
	server, err := fakekdc.Start(testRealm, users, passwords, []string{"cifs/host1.roast.lab"})
	if err != nil {
		t.Fatalf("start fake kdc: %v", err)
	}
	t.Cleanup(server.Close)
	return server.Addr()
}

func writeList(t *testing.T, lines []string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "list.txt")
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")), 0o600); err != nil {
		t.Fatalf("write list: %v", err)
	}
	return path
}

func runCLI(args []string) (int, string, string) {
	var stdout, stderr bytes.Buffer
	code := Run(args, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func TestVersionFlag(t *testing.T) {
	code, out, _ := runCLI([]string{"-version"})
	if code != 0 {
		t.Fatalf("exit = %d", code)
	}
	if !strings.Contains(out, "roastly 0.1.0") {
		t.Fatalf("stdout = %q", out)
	}
}

func TestHelpAndEmptyArgs(t *testing.T) {
	code, out, _ := runCLI(nil)
	if code != 0 {
		t.Fatalf("exit = %d", code)
	}
	if !strings.Contains(out, "Usage:") || !strings.Contains(out, "kerberoast") {
		t.Fatalf("usage = %q", out)
	}
	code, out, _ = runCLI([]string{"--help"})
	if code != 0 || !strings.Contains(out, "Usage:") {
		t.Fatalf("help exit = %d out = %q", code, out)
	}
}

func TestUnknownMode(t *testing.T) {
	code, _, errOut := runCLI([]string{"bruteforce", "-d", testRealm})
	if code != 2 {
		t.Fatalf("exit = %d", code)
	}
	if !strings.Contains(errOut, "unknown command") {
		t.Fatalf("stderr = %q", errOut)
	}
}

func TestMissingRealm(t *testing.T) {
	code, _, errOut := runCLI([]string{"userenum", "--dc", "127.0.0.1", "-U", "x.txt"})
	if code != 2 {
		t.Fatalf("exit = %d", code)
	}
	if !strings.Contains(errOut, "missing target realm") {
		t.Fatalf("stderr = %q", errOut)
	}
}

func TestMissingDC(t *testing.T) {
	code, _, errOut := runCLI([]string{"asrep", "-d", testRealm, "-U", "x.txt"})
	if code != 2 {
		t.Fatalf("exit = %d", code)
	}
	if !strings.Contains(errOut, "missing domain controller") {
		t.Fatalf("stderr = %q", errOut)
	}
}

func TestKerberoastRequiresCredentialsAndSPNs(t *testing.T) {
	code, _, errOut := runCLI([]string{"kerberoast", "-d", testRealm, "--dc", "127.0.0.1", "-u", "alice"})
	if code != 2 || !strings.Contains(errOut, "-u and -p") {
		t.Fatalf("exit = %d stderr = %q", code, errOut)
	}
	code, _, errOut = runCLI([]string{"kerberoast", "-d", testRealm, "--dc", "127.0.0.1", "-u", "alice", "-p", "pw"})
	if code != 2 || !strings.Contains(errOut, "-S or positional") {
		t.Fatalf("exit = %d stderr = %q", code, errOut)
	}
}

func TestBadEtype(t *testing.T) {
	code, _, errOut := runCLI([]string{"asrep", "-d", testRealm, "--dc", "127.0.0.1", "-U", "x.txt", "-e", "3des"})
	if code != 2 || !strings.Contains(errOut, "rc4 or aes256") {
		t.Fatalf("exit = %d stderr = %q", code, errOut)
	}
}

func TestUserenumJSONFlow(t *testing.T) {
	addr := startFake(t)
	usersFile := writeList(t, []string{"alice", "bob", "carol", "dave"})
	args := []string{"userenum", "-d", testRealm, "--dc", addr, "-U", usersFile, "-t", "2000", "-c", "2", "--json", "-q"}
	code, out, errOut := runCLI(args)
	if code != 0 {
		t.Fatalf("exit = %d stderr = %s", code, errOut)
	}
	var env struct {
		Tool    string `json:"tool"`
		Version string `json:"version"`
		Results []struct {
			User   string `json:"user"`
			Realm  string `json:"realm"`
			Status string `json:"status"`
			Detail string `json:"detail"`
			Hash   string `json:"hash"`
		} `json:"results"`
		Summary struct {
			Mode      string `json:"mode"`
			Attempted int    `json:"attempted"`
			Found     int    `json:"found"`
			Valid     int    `json:"valid"`
			Unknown   int    `json:"unknown"`
			Errors    int    `json:"errors"`
		} `json:"summary"`
	}
	if err := json.Unmarshal([]byte(out), &env); err != nil {
		t.Fatalf("json: %v\n%s", err, out)
	}
	if env.Tool != "roastly" || env.Version == "" {
		t.Fatalf("envelope = %+v", env)
	}
	byUser := map[string]struct {
		Status string
		Detail string
		Hash   string
	}{}
	for _, r := range env.Results {
		byUser[r.User] = struct {
			Status string
			Detail string
			Hash   string
		}{r.Status, r.Detail, r.Hash}
	}
	want := map[string]struct {
		Status string
		Detail string
	}{
		"alice": {"valid", "PREAUTH_REQUIRED"},
		"bob":   {"unknown", "PRINCIPAL_UNKNOWN"},
		"carol": {"roastable", "DONT_REQ_PREAUTH"},
		"dave":  {"disabled", "CLIENT_REVOKED"},
	}
	if len(byUser) != 4 {
		t.Fatalf("results = %d", len(byUser))
	}
	for user, w := range want {
		got, ok := byUser[user]
		if !ok {
			t.Fatalf("missing result for %s", user)
		}
		if got.Status != w.Status || got.Detail != w.Detail {
			t.Errorf("%s = %s (%s), want %s (%s)", user, got.Status, got.Detail, w.Status, w.Detail)
		}
		if got.Hash != "" {
			t.Errorf("%s should not carry a hash in userenum mode", user)
		}
	}
	s := env.Summary
	if s.Mode != "userenum" || s.Attempted != 4 || s.Valid != 1 || s.Found != 1 || s.Unknown != 2 || s.Errors != 0 {
		t.Fatalf("summary = %+v", s)
	}
}

func TestAsrepFlowEmitsHashLine(t *testing.T) {
	addr := startFake(t)
	usersFile := writeList(t, []string{"carol", "bob"})
	args := []string{"asrep", "-d", testRealm, "--dc", addr, "-U", usersFile, "-t", "2000", "-c", "1", "-q"}
	code, out, errOut := runCLI(args)
	if code != 0 {
		t.Fatalf("exit = %d stderr = %s", code, errOut)
	}
	if !strings.Contains(out, asrepHashLine+"\n") {
		t.Fatalf("stdout missing hash line:\n%s", out)
	}
	if !strings.Contains(out, "bob@ROAST.LAB unknown (PRINCIPAL_UNKNOWN)") {
		t.Fatalf("stdout missing unknown status:\n%s", out)
	}
}

func TestAsrepOutputFile(t *testing.T) {
	addr := startFake(t)
	usersFile := writeList(t, []string{"carol"})
	outPath := filepath.Join(t.TempDir(), "hashes.txt")
	args := []string{"asrep", "-d", testRealm, "--dc", addr, "-U", usersFile, "-t", "2000", "-c", "1", "-q", "-o", outPath}
	code, out, errOut := runCLI(args)
	if code != 0 {
		t.Fatalf("exit = %d stderr = %s", code, errOut)
	}
	if strings.Contains(out, "$krb5asrep") {
		t.Fatalf("hash should go to the file, stdout = %s", out)
	}
	data, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read output: %v", err)
	}
	if !strings.Contains(string(data), asrepHashLine) {
		t.Fatalf("file = %q", data)
	}
}

func TestKerberoastFlow(t *testing.T) {
	addr := startFake(t)
	spnFile := writeList(t, []string{"cifs/host1.roast.lab", "ldap/missing.roast.lab"})
	args := []string{"kerberoast", "-d", testRealm, "--dc", addr, "-u", "alice", "-p", "password123", "-S", spnFile, "-t", "2000", "-c", "1", "-q"}
	code, out, errOut := runCLI(args)
	if code != 0 {
		t.Fatalf("exit = %d stderr = %s", code, errOut)
	}
	if !strings.Contains(out, tgsHashLine+"\n") {
		t.Fatalf("stdout missing tgs hash line:\n%s", out)
	}
	if !strings.Contains(out, "ldap/missing.roast.lab spn-unknown (S_PRINCIPAL_UNKNOWN)") {
		t.Fatalf("stdout missing spn-unknown status:\n%s", out)
	}
}

func TestKerberoastPositionalSPN(t *testing.T) {
	addr := startFake(t)
	args := []string{
		"kerberoast", "-d", testRealm, "--dc", addr,
		"-u", "alice", "-p", "password123", "-t", "2000", "-c", "1", "-q",
		"cifs/host1.roast.lab",
	}
	code, out, errOut := runCLI(args)
	if code != 0 {
		t.Fatalf("exit = %d stderr = %s", code, errOut)
	}
	if !strings.Contains(out, tgsHashLine+"\n") {
		t.Fatalf("stdout missing tgs hash line:\n%s", out)
	}
}

func TestKerberoastWrongPassword(t *testing.T) {
	addr := startFake(t)
	spnFile := writeList(t, []string{"cifs/host1.roast.lab"})
	args := []string{"kerberoast", "-d", testRealm, "--dc", addr, "-u", "alice", "-p", "hunter2", "-S", spnFile, "-t", "2000", "-c", "1", "-q"}
	code, out, errOut := runCLI(args)
	if code != 1 {
		t.Fatalf("exit = %d stderr = %s", code, errOut)
	}
	if !strings.Contains(out, "alice@ROAST.LAB badpassword (PREAUTH_FAILED)") {
		t.Fatalf("stdout = %s", out)
	}
}

func TestSafeStop(t *testing.T) {
	addr := startFake(t)
	usersFile := writeList(t, []string{"carol", "alice", "bob1", "bob2", "bob3"})
	args := []string{"userenum", "-d", testRealm, "--dc", addr, "-U", usersFile, "-t", "2000", "-c", "1", "--safe", "1", "-q"}
	code, _, errOut := runCLI(args)
	if code != 0 {
		t.Fatalf("exit = %d stderr = %s", code, errOut)
	}
	code, out, _ := runCLI(append(args, "--json"))
	if code != 0 {
		t.Fatalf("exit = %d", code)
	}
	var env struct {
		Summary struct {
			Attempted int `json:"attempted"`
			Found     int `json:"found"`
			Valid     int `json:"valid"`
		} `json:"summary"`
	}
	if err := json.Unmarshal([]byte(out), &env); err != nil {
		t.Fatalf("json: %v\n%s", err, out)
	}
	if env.Summary.Found+env.Summary.Valid != 1 {
		t.Fatalf("findings = %+v", env.Summary)
	}
	if env.Summary.Attempted != 1 {
		t.Fatalf("attempted = %d, want 1 (stop right after the first finding)", env.Summary.Attempted)
	}
}

func TestAbortOnTransportErrorWithoutContinue(t *testing.T) {
	usersFile := writeList(t, []string{"alice", "carol", "bob1", "bob2"})
	args := []string{"userenum", "-d", testRealm, "--dc", "127.0.0.1:1", "-U", usersFile, "-t", "1000", "-c", "1"}
	code, _, errOut := runCLI(args)
	if code != 1 {
		t.Fatalf("exit = %d stderr = %s", code, errOut)
	}
	code, out, _ := runCLI(append(args, "--json"))
	if code != 1 {
		t.Fatalf("exit = %d", code)
	}
	var env struct {
		Summary struct {
			Attempted int `json:"attempted"`
			Errors    int `json:"errors"`
		} `json:"summary"`
	}
	if err := json.Unmarshal([]byte(out), &env); err != nil {
		t.Fatalf("json: %v\n%s", err, out)
	}
	if env.Summary.Attempted != 1 || env.Summary.Errors != 1 {
		t.Fatalf("summary = %+v, want a single attempt then abort", env.Summary)
	}
}

func TestContinueFlagKeepsGoing(t *testing.T) {
	usersFile := writeList(t, []string{"alice", "carol", "bob1", "bob2"})
	args := []string{"userenum", "-d", testRealm, "--dc", "127.0.0.1:1", "-U", usersFile, "-t", "1000", "-c", "1", "--continue", "--json", "-q"}
	code, out, errOut := runCLI(args)
	if code != 1 {
		t.Fatalf("exit = %d stderr = %s", code, errOut)
	}
	var env struct {
		Summary struct {
			Attempted int `json:"attempted"`
			Errors    int `json:"errors"`
		} `json:"summary"`
	}
	if err := json.Unmarshal([]byte(out), &env); err != nil {
		t.Fatalf("json: %v\n%s", err, out)
	}
	if env.Summary.Attempted != 4 || env.Summary.Errors != 4 {
		t.Fatalf("summary = %+v, want all four attempted", env.Summary)
	}
}

func TestUsageIncludesModesAndFlags(t *testing.T) {
	var buf bytes.Buffer
	usage(&buf)
	text := buf.String()
	for _, needle := range []string{"userenum", "asrep", "kerberoast", "--dc", "--safe", "--continue", "--json", "-version"} {
		if !strings.Contains(text, needle) {
			t.Errorf("usage missing %q", needle)
		}
	}
}
