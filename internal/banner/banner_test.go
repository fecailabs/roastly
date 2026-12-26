package banner

import (
	"bytes"
	"strings"
	"testing"
)

func TestPrintIncludesVersionAndScope(t *testing.T) {
	var plain, colored bytes.Buffer
	Print(&plain, false)
	Print(&colored, true)
	for _, buf := range []*bytes.Buffer{&plain, &colored} {
		out := buf.String()
		if !strings.Contains(out, "roastly "+Version) {
			t.Errorf("banner missing version: %q", out)
		}
		if !strings.Contains(out, "Authorised use only") {
			t.Errorf("banner missing scope warning: %q", out)
		}
		if !strings.Contains(out, "ROASTLY") && !strings.Contains(out, "____") {
			t.Errorf("banner missing art: %q", out)
		}
	}
	if !strings.Contains(colored.String(), "\x1b[36m") {
		t.Error("colored banner missing ANSI code")
	}
	if strings.Contains(plain.String(), "\x1b[") {
		t.Error("plain banner must not contain ANSI codes")
	}
}

func TestVersionConstant(t *testing.T) {
	if Version != "0.1.0" {
		t.Errorf("version = %q", Version)
	}
}
