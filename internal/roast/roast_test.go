package roast

import (
	"bytes"
	"errors"
	"strconv"
	"testing"
)

func TestFormatASRepHashRC4(t *testing.T) {
	cipher := append(bytes.Repeat([]byte{0xa0}, 16), bytes.Repeat([]byte{0xc0}, 16)...)
	got, err := FormatASRepHash("carol", "ROAST.LAB", 23, cipher)
	if err != nil {
		t.Fatalf("FormatASRepHash: %v", err)
	}
	want := "$krb5asrep$23$carol@ROAST.LAB:" +
		"a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0" + "$" +
		"c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0"
	if got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
}

func TestFormatASRepHashAES(t *testing.T) {
	cipher := bytes.Repeat([]byte{0x11}, 40)
	for _, etype := range []int{17, 18} {
		got, err := FormatASRepHash("dave", "ROAST.LAB", etype, cipher)
		if err != nil {
			t.Fatalf("etype %d: %v", etype, err)
		}
		want := "$krb5asrep$" + strconv.Itoa(etype) + "$dave@ROAST.LAB:" + hexRepeat(0x11, 40)
		if got != want {
			t.Fatalf("etype %d:\n got %s\nwant %s", etype, got, want)
		}
		if len(got) != len("$krb5asrep$18$dave@ROAST.LAB:")+80 {
			t.Fatalf("etype %d: unexpected length", etype)
		}
	}
}

func TestFormatTGSRepHashRC4(t *testing.T) {
	cipher := append(bytes.Repeat([]byte{0x90}, 16), bytes.Repeat([]byte{0xb0}, 24)...)
	got, err := FormatTGSRepHash("alice", "ROAST.LAB", "cifs/host1.roast.lab", 23, cipher)
	if err != nil {
		t.Fatalf("FormatTGSRepHash: %v", err)
	}
	want := "$krb5tgs$23$*alice$ROAST.LAB$cifs/host1.roast.lab$*" +
		"90909090909090909090909090909090" + "$" +
		"b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0"
	if got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
}

func TestFormatTGSRepHashAES(t *testing.T) {
	cipher := bytes.Repeat([]byte{0x2c}, 32)
	got, err := FormatTGSRepHash("alice", "ROAST.LAB", "HOST/host1.roast.lab", 18, cipher)
	if err != nil {
		t.Fatalf("FormatTGSRepHash: %v", err)
	}
	want := "$krb5tgs$18$*alice$ROAST.LAB$HOST/host1.roast.lab$*" + hexRepeat(0x2c, 32)
	if got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
}

func TestFormatRejectsShortCipher(t *testing.T) {
	if _, err := FormatASRepHash("u", "R", 23, bytes.Repeat([]byte{0x00}, 16)); !errors.Is(err, ErrShortRC4Cipher) {
		t.Errorf("16-byte rc4 cipher err = %v", err)
	}
	if _, err := FormatTGSRepHash("u", "R", "s", 23, nil); !errors.Is(err, ErrShortRC4Cipher) {
		t.Errorf("nil rc4 cipher err = %v", err)
	}
	if _, err := FormatASRepHash("u", "R", 18, nil); err == nil {
		t.Error("nil aes cipher should fail")
	}
	if _, err := FormatASRepHash("u", "R", 23, bytes.Repeat([]byte{0x00}, 17)); err != nil {
		t.Errorf("17-byte cipher should split: %v", err)
	}
}

func TestIsFinding(t *testing.T) {
	if !IsFinding(StatusRoastable) || !IsFinding(StatusValid) {
		t.Error("roastable and valid are findings")
	}
	if IsFinding(StatusUnknown) || IsFinding(StatusError) || IsFinding(StatusDisabled) {
		t.Error("unknown, error and disabled are not findings")
	}
}

func hexRepeat(b byte, n int) string {
	out := make([]byte, n*2)
	const digits = "0123456789abcdef"
	for i := 0; i < n; i++ {
		out[i*2] = digits[b>>4]
		out[i*2+1] = digits[b&0x0f]
	}
	return string(out)
}
