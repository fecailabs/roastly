package parse

import (
	"bytes"
	"testing"
	"time"

	"github.com/fecailabs/roastly/internal/asn1"
)

const realm = "ROAST.LAB"

var (
	asrepCipher = append(bytes.Repeat([]byte{0xa0}, 16), bytes.Repeat([]byte{0xc0}, 16)...)
	tgsCipher   = append(bytes.Repeat([]byte{0x90}, 16), bytes.Repeat([]byte{0xb0}, 24)...)
)

func krbError(code int, etext string) []byte {
	kids := [][]byte{
		asn1.CtxInt(0, 5),
		asn1.CtxInt(1, MsgKRBError),
		asn1.CtxTime(4, time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)),
		asn1.CtxInt(5, 0),
		asn1.CtxInt(6, int64(code)),
	}
	if etext != "" {
		kids = append(kids, asn1.CtxString(11, etext))
	}
	return asn1.Application(MsgKRBError, asn1.Sequence(kids...))
}

func ticket(realm string, sname []string) []byte {
	return asn1.Application(1, asn1.Sequence(
		asn1.CtxInt(0, 5),
		asn1.CtxString(1, realm),
		asn1.CtxPrincipalName(2, 2, sname),
		asn1.CtxSequence(3, asn1.CtxInt(0, 23), asn1.CtxOctet(2, bytes.Repeat([]byte{0x42}, 32))),
	))
}

func kdcRep(appTag byte, msgType int, crealm, cname string, tkt []byte, etype int, cipher []byte) []byte {
	return asn1.Application(appTag, asn1.Sequence(
		asn1.CtxInt(0, 5),
		asn1.CtxInt(1, int64(msgType)),
		asn1.CtxString(2, crealm),
		asn1.CtxPrincipalName(3, 1, []string{cname}),
		asn1.Context(4, tkt),
		asn1.CtxSequence(5, asn1.CtxInt(0, int64(etype)), asn1.CtxOctet(2, cipher)),
	))
}

func TestKRBErrorLabels(t *testing.T) {
	cases := []struct {
		code  int
		label string
	}{
		{6, "PRINCIPAL_UNKNOWN"},
		{18, "CLIENT_REVOKED"},
		{24, "PREAUTH_FAILED"},
		{25, "PREAUTH_REQUIRED"},
		{7, "S_PRINCIPAL_UNKNOWN"},
		{14, "ETYPE_NOSUPP"},
		{26, "PREAUTH_REJECTED"},
		{99, "KDC_ERR_99"},
	}
	for _, c := range cases {
		raw := krbError(c.code, "some detail")
		rep, err := Parse(raw)
		if err != nil {
			t.Fatalf("parse error reply code %d: %v", c.code, err)
		}
		if rep.Kind != KindError {
			t.Errorf("code %d: kind = %v", c.code, rep.Kind)
		}
		if rep.ErrorCode != c.code {
			t.Errorf("code %d: parsed %d", c.code, rep.ErrorCode)
		}
		if got := ErrorCodeLabel(rep.ErrorCode); got != c.label {
			t.Errorf("code %d: label = %s want %s", c.code, got, c.label)
		}
		if rep.EText != "some detail" {
			t.Errorf("code %d: etext = %q", c.code, rep.EText)
		}
	}
	raw := krbError(25, "")
	rep, err := Parse(raw)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if rep.EText != "" {
		t.Errorf("etext = %q, want empty", rep.EText)
	}
}

func TestKRBErrorRequiresCode(t *testing.T) {
	raw := asn1.Application(MsgKRBError, asn1.Sequence(
		asn1.CtxInt(0, 5),
		asn1.CtxInt(1, MsgKRBError),
	))
	if _, err := Parse(raw); err == nil {
		t.Fatal("KRB-ERROR without error-code should fail")
	}
}

func TestASRepParse(t *testing.T) {
	tkt := ticket(realm, []string{"krbtgt", realm})
	raw := kdcRep(AppTagASRep, MsgASRep, realm, "carol", tkt, 23, asrepCipher)
	rep, err := Parse(raw)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if rep.Kind != KindASRep {
		t.Fatalf("kind = %v", rep.Kind)
	}
	if rep.Crealm != realm {
		t.Errorf("crealm = %q", rep.Crealm)
	}
	if rep.Cname != "carol" {
		t.Errorf("cname = %q", rep.Cname)
	}
	if rep.SPN() != "krbtgt/"+realm {
		t.Errorf("spn = %q", rep.SPN())
	}
	if rep.Etype != 23 {
		t.Errorf("etype = %d", rep.Etype)
	}
	if rep.Kvno != -1 {
		t.Errorf("kvno = %d, want -1 when absent", rep.Kvno)
	}
	if !bytes.Equal(rep.Cipher, asrepCipher) {
		t.Errorf("cipher = %x", rep.Cipher)
	}
	if len(rep.TicketRaw) == 0 || rep.TicketRaw[0] != 0x61 {
		t.Errorf("ticket raw must start with the application 1 tag, got %#x", rep.TicketRaw[0])
	}
}

func TestASRepWithKvno(t *testing.T) {
	raw := asn1.Application(AppTagASRep, asn1.Sequence(
		asn1.CtxInt(0, 5),
		asn1.CtxInt(1, MsgASRep),
		asn1.CtxString(2, realm),
		asn1.CtxPrincipalName(3, 1, []string{"carol"}),
		asn1.Context(4, ticket(realm, []string{"krbtgt", realm})),
		asn1.CtxSequence(5, asn1.CtxInt(0, 18), asn1.CtxInt(1, 2), asn1.CtxOctet(2, asrepCipher)),
	))
	rep, err := Parse(raw)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if rep.Etype != 18 || rep.Kvno != 2 {
		t.Errorf("etype/kvno = %d/%d", rep.Etype, rep.Kvno)
	}
}

func TestTGSRepParse(t *testing.T) {
	tkt := ticket(realm, []string{"cifs", "host1.roast.lab"})
	raw := kdcRep(AppTagTGSRep, MsgTGSRep, realm, "alice", tkt, 23, tgsCipher)
	rep, err := Parse(raw)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if rep.Kind != KindTGSRep {
		t.Fatalf("kind = %v", rep.Kind)
	}
	if rep.Cname != "alice" {
		t.Errorf("cname = %q", rep.Cname)
	}
	if rep.SPN() != "cifs/host1.roast.lab" {
		t.Errorf("spn = %q", rep.SPN())
	}
	if !bytes.Equal(rep.Cipher, tgsCipher) {
		t.Errorf("cipher = %x", rep.Cipher)
	}
}

func TestMsgTypeMismatch(t *testing.T) {
	raw := kdcRep(AppTagASRep, MsgTGSRep, realm, "carol", ticket(realm, nil), 23, asrepCipher)
	if _, err := Parse(raw); err == nil {
		t.Fatal("AS-REP tag with TGS-REP msg-type should fail")
	}
}

func TestParseRejectsGarbage(t *testing.T) {
	if _, err := Parse(nil); err == nil {
		t.Error("nil input should fail")
	}
	if _, err := Parse([]byte{0x6b, 0x05, 0x30, 0x03}); err == nil {
		t.Error("truncated reply should fail")
	}
	if _, err := Parse([]byte{0x6a, 0x05, 0x30, 0x03, 0x02, 0x01, 0x05}); err == nil {
		t.Error("AS-REQ application tag should be rejected")
	}
	if _, err := Parse([]byte{0x04, 0x03, 0x02, 0x01, 0x05}); err == nil {
		t.Error("universal tag should be rejected")
	}
}

func TestSessionKeyFromPlain(t *testing.T) {
	key := bytes.Repeat([]byte{0x5a}, 16)
	plain := asn1.Sequence(
		asn1.CtxSequence(0, asn1.CtxInt(0, 23), asn1.CtxOctet(1, key)),
		asn1.CtxSequence(1, asn1.CtxSequence(0, asn1.CtxInt(0, 0))),
		asn1.CtxTime(3, time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)),
	)
	etype, got, err := SessionKeyFromPlain(plain)
	if err != nil {
		t.Fatalf("SessionKeyFromPlain: %v", err)
	}
	if etype != 23 {
		t.Errorf("etype = %d", etype)
	}
	if !bytes.Equal(got, key) {
		t.Errorf("key = %x", got)
	}
	if _, _, err := SessionKeyFromPlain([]byte{0x30, 0x00}); err == nil {
		t.Error("enc-kdc-rep-part without key should fail")
	}
}
