package asn1

import (
	"bytes"
	"encoding/hex"
	"testing"
	"time"
)

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad hex fixture: %v", err)
	}
	return b
}

func TestEncodeIntegerBoundaries(t *testing.T) {
	cases := []struct {
		v    int64
		want string
	}{
		{0, "020100"},
		{1, "020101"},
		{5, "020105"},
		{23, "020117"},
		{127, "02017f"},
		{128, "02020080"},
		{255, "020200ff"},
		{256, "02020100"},
		{32767, "02027fff"},
		{32768, "0203008000"},
		{0x123456, "0203123456"},
		{-1, "0201ff"},
		{-2, "0201fe"},
		{-128, "020180"},
		{-129, "0202ff7f"},
		{-32768, "02028000"},
	}
	for _, c := range cases {
		got := hex.EncodeToString(Int(c.v))
		if got != c.want {
			t.Errorf("Int(%d) = %s, want %s", c.v, got, c.want)
		}
	}
}

func TestEncodeLongFormLength(t *testing.T) {
	content := bytes.Repeat([]byte{0x41}, 200)
	got := hex.EncodeToString(TLV(TagOctetString, content))
	want := "0481c8" + hex.EncodeToString(content)
	if got != want {
		t.Errorf("long-form length mismatch: got %s want %s", got, want)
	}
}

func TestEncodeContextAndApplicationTags(t *testing.T) {
	if got := hex.EncodeToString(CtxInt(0, 5)); got != "a003020105" {
		t.Errorf("CtxInt = %s", got)
	}
	if got := hex.EncodeToString(Application(10, []byte{0x02, 0x01, 0x05})); got != "6a03020105" {
		t.Errorf("Application(10) = %s", got)
	}
	if got := hex.EncodeToString(Application(30, []byte{0x02, 0x01, 0x05})); got != "7e03020105" {
		t.Errorf("Application(30) = %s", got)
	}
	if got := hex.EncodeToString(Sequence(Int(2), Bool(true))); got != "30060201020101ff" {
		t.Errorf("Sequence = %s", got)
	}
	if got := hex.EncodeToString(CtxBitString(0, 0, []byte{0x60, 0x00, 0x00, 0x00})); got != "a00703050060000000" {
		t.Errorf("CtxBitString = %s", got)
	}
}

func TestPrincipalNameEncoding(t *testing.T) {
	got := hex.EncodeToString(PrincipalName(1, []string{"alice"}))
	want := "3010a003020101a10930071b05616c696365"
	if got != want {
		t.Errorf("PrincipalName = %s want %s", got, want)
	}
}

func TestFormatTime(t *testing.T) {
	ts := time.Date(2026, 1, 2, 3, 4, 5, 999_000_000, time.UTC)
	if got := FormatTime(ts); got != "20260102030405Z" {
		t.Errorf("FormatTime = %s", got)
	}
	back, err := ParseTime("20260102030405Z")
	if err != nil {
		t.Fatalf("ParseTime: %v", err)
	}
	if !back.Equal(time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)) {
		t.Errorf("ParseTime round trip = %v", back)
	}
	if _, err := ParseTime("20260102030405.123Z"); err == nil {
		t.Error("fractional time should be rejected")
	}
}

func TestParseRoundTrip(t *testing.T) {
	raw := bytes.Join([][]byte{
		CtxInt(0, 5),
		CtxInt(1, 10),
		CtxSequence(4, CtxBitString(0, 0, []byte{0x60, 0x00, 0x00, 0x00})),
	}, nil)
	kids, err := ParseAll(raw)
	if err != nil {
		t.Fatalf("ParseAll: %v", err)
	}
	if len(kids) != 3 {
		t.Fatalf("got %d children, want 3", len(kids))
	}
	if kids[0].Class != ClassContext || kids[0].Tag != 0 || !kids[0].Constructed {
		t.Errorf("child 0 header wrong: %+v", kids[0])
	}
	if v, err := kids[0].Int(); err != nil || v != 5 {
		t.Errorf("child 0 int = %d err %v", v, err)
	}
	if v, err := kids[1].Int(); err != nil || v != 10 {
		t.Errorf("child 1 int = %d err %v", v, err)
	}
	body, err := kids[2].Inner()
	if err != nil {
		t.Fatalf("req-body Inner: %v", err)
	}
	if opts, ok := body.Find(0); !ok {
		t.Error("Find(0) inside req-body failed")
	} else if got := hex.EncodeToString(opts.Content); got != "03050060000000" {
		t.Errorf("kdc-options content = %s", got)
	}
}

func TestParseErrors(t *testing.T) {
	if _, _, err := Parse([]byte{0x30}); err == nil {
		t.Error("short input should fail")
	}
	if _, _, err := Parse([]byte{0x30, 0x80}); err == nil {
		t.Error("indefinite length should fail")
	}
	if _, _, err := Parse([]byte{0x30, 0x05, 0x01, 0x02}); err == nil {
		t.Error("declared length beyond input should fail")
	}
	if _, _, err := Parse([]byte{0x5f, 0x10, 0x01, 0x00}); err == nil {
		t.Error("high tag number should fail")
	}
	long := append([]byte{0x04, 0x82, 0x01, 0x00}, bytes.Repeat([]byte{0x00}, 256)...)
	if _, _, err := Parse(long); err != nil {
		t.Errorf("two-byte long length should parse, got %v", err)
	}
}

func TestInnerAndFind(t *testing.T) {
	enc := CtxSequence(6, CtxInt(0, 9))
	root, _, err := Parse(enc)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	inner, err := root.Inner()
	if err != nil {
		t.Fatalf("Inner: %v", err)
	}
	key, ok := inner.Find(0)
	if !ok {
		t.Fatal("Find(0) inside inner element failed")
	}
	if v, err := key.Int(); err != nil || v != 9 {
		t.Errorf("inner int = %d err %v", v, err)
	}
	if _, ok := root.Find(9); ok {
		t.Error("Find should miss tags that do not exist")
	}
	bare := Element{Constructed: false, Content: []byte{0x30}}
	if _, err := bare.Children(); err == nil {
		t.Error("Children on primitive should fail")
	}
}
