package request

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"github.com/fecailabs/roastly/internal/asn1"
	"github.com/fecailabs/roastly/internal/crypto"
)

var (
	vectorKey = []byte{
		0x88, 0x46, 0xf7, 0xea, 0xee, 0x8f, 0xb1, 0x17,
		0xad, 0x06, 0xbd, 0xd8, 0x30, 0xb7, 0x58, 0x6c,
	}
	vectorConf  = []byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77}
	vectorTime  = time.Date(2026, 1, 2, 3, 4, 5, 999_000_000, time.UTC)
	sessionKey  = bytes.Repeat([]byte{0x5a}, 16)
	fakeTicket  = ticketFixture("ROAST.LAB")
	vectorRealm = "ROAST.LAB"
)

func ticketFixture(realm string) []byte {
	return asn1.Application(1, asn1.Sequence(
		asn1.CtxInt(0, 5),
		asn1.CtxString(1, realm),
		asn1.CtxPrincipalName(2, NameTypeService, []string{"krbtgt", realm}),
		asn1.CtxSequence(3,
			asn1.CtxInt(0, int64(EtypeRC4)),
			asn1.CtxOctet(2, bytes.Repeat([]byte{0x42}, 32)),
		),
	))
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad hex fixture: %v", err)
	}
	return b
}

func topLevelFields(t *testing.T, raw []byte) []asn1.Element {
	t.Helper()
	root, _, err := asn1.Parse(raw)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if root.Class != asn1.ClassApplication {
		t.Fatalf("class = %d, want application", root.Class)
	}
	inner, err := root.Inner()
	if err != nil {
		t.Fatalf("inner: %v", err)
	}
	kids, err := inner.Children()
	if err != nil {
		t.Fatalf("fields: %v", err)
	}
	return kids
}

func ctxChild(t *testing.T, kids []asn1.Element, tag byte) asn1.Element {
	t.Helper()
	for _, k := range kids {
		if k.Class == asn1.ClassContext && k.Tag == tag {
			return k
		}
	}
	t.Fatalf("no child with context tag %d", tag)
	return asn1.Element{}
}

func ctxChildOrNil(kids []asn1.Element, tag byte) (asn1.Element, bool) {
	for _, k := range kids {
		if k.Class == asn1.ClassContext && k.Tag == tag {
			return k, true
		}
	}
	return asn1.Element{}, false
}

func bodyElement(t *testing.T, kids []asn1.Element) asn1.Element {
	t.Helper()
	el := ctxChild(t, kids, 4)
	inner, err := el.Inner()
	if err != nil {
		t.Fatalf("req-body inner: %v", err)
	}
	return inner
}

func octetInner(t *testing.T, el asn1.Element) asn1.Element {
	t.Helper()
	os, err := el.Inner()
	if err != nil {
		t.Fatalf("octet inner: %v", err)
	}
	if os.Tag != asn1.TagOctetString {
		t.Fatalf("expected octet string, got tag %#x", os.Tag)
	}
	root, _, err := asn1.Parse(os.Content)
	if err != nil {
		t.Fatalf("octet content: %v", err)
	}
	return root
}

func cipherOf(t *testing.T, el asn1.Element) []byte {
	t.Helper()
	os, err := el.Inner()
	if err != nil {
		t.Fatalf("cipher inner: %v", err)
	}
	if os.Tag != asn1.TagOctetString {
		t.Fatalf("expected octet string, got tag %#x", os.Tag)
	}
	return os.Content
}

func principalString(t *testing.T, el asn1.Element) string {
	t.Helper()
	inner, err := el.Inner()
	if err != nil {
		t.Fatalf("principal inner: %v", err)
	}
	nameSeq, ok := inner.Find(1)
	if !ok {
		t.Fatal("name-string missing")
	}
	seqBody, err := nameSeq.Inner()
	if err != nil {
		t.Fatalf("name-string inner: %v", err)
	}
	strs, err := seqBody.Children()
	if err != nil {
		t.Fatalf("name strings: %v", err)
	}
	parts := make([]string, 0, len(strs))
	for _, s := range strs {
		v, err := s.String()
		if err != nil {
			t.Fatalf("name part: %v", err)
		}
		parts = append(parts, v)
	}
	return strings.Join(parts, "/")
}

func TestPAEncTimestampVector(t *testing.T) {
	got, err := PAEncTimestamp(vectorKey, vectorTime, vectorConf)
	if err != nil {
		t.Fatalf("PAEncTimestamp: %v", err)
	}
	want := mustHex(t, "3036a003020117a22f042d0011223344556677c28c7af82ee2fd7d79e4fc05d7579c54efa6089280623ce5e0d2de9e39c8142549b121755e")
	if !bytes.Equal(got, want) {
		t.Fatalf("pinned PA-ENC-TIMESTAMP mismatch:\n got %x\nwant %x", got, want)
	}
}

func TestPAEncTimestampComposition(t *testing.T) {
	plain := asn1.Sequence(asn1.CtxTime(0, vectorTime))
	if got, want := hex.EncodeToString(plain), "3013a011180f32303236303130323033303430355a"; got != want {
		t.Fatalf("PA-ENC-TS-ENC plaintext = %s want %s", got, want)
	}
	token, err := crypto.RC4HMACEncrypt(crypto.UsagePreauthTimestamp, vectorKey, plain, vectorConf)
	if err != nil {
		t.Fatalf("RC4HMACEncrypt: %v", err)
	}
	want := asn1.Sequence(asn1.CtxInt(0, int64(EtypeRC4)), asn1.CtxOctet(2, token))
	got, err := PAEncTimestamp(vectorKey, vectorTime, vectorConf)
	if err != nil {
		t.Fatalf("PAEncTimestamp: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("builder output differs from manual crypto+DER composition")
	}
	back, err := crypto.RC4HMACDecrypt(crypto.UsagePreauthTimestamp, vectorKey, token)
	if err != nil {
		t.Fatalf("decrypt: %v", err)
	}
	if !bytes.Equal(back, plain) {
		t.Fatal("token does not round trip to the timestamp plaintext")
	}
}

func TestASReqNoPreAuthStructure(t *testing.T) {
	raw := ASReqNoPreAuth("alice", vectorRealm, []int{EtypeRC4}, 42, vectorTime)
	root, _, err := asn1.Parse(raw)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if root.Class != asn1.ClassApplication || root.Tag != MsgTypeASReq {
		t.Fatalf("application tag = %#x/%d", root.Class, root.Tag)
	}
	kids := topLevelFields(t, raw)
	if len(kids) != 3 {
		t.Fatalf("top level children = %d, want pvno/msgtype/req-body", len(kids))
	}
	if v, err := kids[0].Int(); err != nil || v != 5 {
		t.Errorf("pvno = %d err %v", v, err)
	}
	if v, err := kids[1].Int(); err != nil || v != MsgTypeASReq {
		t.Errorf("msg-type = %d err %v", v, err)
	}
	if _, ok := ctxChildOrNil(kids, 3); ok {
		t.Error("no-preauth AS-REQ must not carry padata")
	}
	body := bodyElement(t, kids)
	bodyKids := mustChildren(t, body)
	if got := hex.EncodeToString(ctxChild(t, bodyKids, 0).Content); got != "03050060000000" {
		t.Errorf("kdc-options = %s", got)
	}
	if s := principalString(t, ctxChild(t, bodyKids, 1)); s != "alice" {
		t.Errorf("cname = %q", s)
	}
	realmEl := ctxChild(t, bodyKids, 2)
	if v, err := realmEl.String(); err != nil || v != vectorRealm {
		t.Errorf("realm = %q err %v", v, err)
	}
	if s := principalString(t, ctxChild(t, bodyKids, 3)); s != "krbtgt/"+vectorRealm {
		t.Errorf("sname = %q", s)
	}
	if v, err := ctxChild(t, bodyKids, 7).Int(); err != nil || v != 42 {
		t.Errorf("nonce = %d err %v", v, err)
	}
	etypes := ctxChild(t, bodyKids, 8)
	seq, err := etypes.Inner()
	if err != nil {
		t.Fatalf("etype seq: %v", err)
	}
	items := mustChildren(t, seq)
	if len(items) != 1 {
		t.Fatalf("etype items = %d", len(items))
	}
	if v, err := items[0].Int(); err != nil || v != EtypeRC4 {
		t.Errorf("etype = %d err %v", v, err)
	}
}

func mustChildren(t *testing.T, el asn1.Element) []asn1.Element {
	t.Helper()
	kids, err := el.Children()
	if err != nil {
		t.Fatalf("children: %v", err)
	}
	return kids
}

func TestASReqPreAuthStructure(t *testing.T) {
	raw, err := ASReqPreAuth("alice", vectorRealm, vectorKey, []int{EtypeRC4}, 7, vectorTime, vectorConf)
	if err != nil {
		t.Fatalf("ASReqPreAuth: %v", err)
	}
	kids := topLevelFields(t, raw)
	if len(kids) != 4 {
		t.Fatalf("top level children = %d, want pvno/msgtype/padata/req-body", len(kids))
	}
	pa := ctxChild(t, kids, 3)
	paSeq, err := pa.Inner()
	if err != nil {
		t.Fatalf("padata seq: %v", err)
	}
	items := mustChildren(t, paSeq)
	if len(items) != 1 {
		t.Fatalf("padata items = %d", len(items))
	}
	entryKids := mustChildren(t, items[0])
	if len(entryKids) != 2 {
		t.Fatalf("pa-data fields = %d", len(entryKids))
	}
	if v, err := entryKids[0].Int(); err != nil || v != PATypeEncTimestamp {
		t.Errorf("padata-type = %d err %v", v, err)
	}
	enc := octetInner(t, entryKids[1])
	encKids := mustChildren(t, enc)
	if v, err := encKids[0].Int(); err != nil || v != EtypeRC4 {
		t.Errorf("enc etype = %d err %v", v, err)
	}
	plain, err := crypto.RC4HMACDecrypt(crypto.UsagePreauthTimestamp, vectorKey, cipherOf(t, encKids[1]))
	if err != nil {
		t.Fatalf("preauth token must decrypt with the client key: %v", err)
	}
	if got, want := hex.EncodeToString(plain), "3013a011180f32303236303130323033303430355a"; got != want {
		t.Errorf("decrypted timestamp = %s want %s", got, want)
	}
}

func TestTGSReqStructure(t *testing.T) {
	tgt := TGT{Realm: vectorRealm, Raw: fakeTicket, SessionKey: sessionKey, SessionEtype: EtypeRC4}
	raw, err := TGSReq(vectorRealm, "alice", "cifs/host1.roast.lab", tgt, []int{EtypeRC4}, 9, vectorTime, vectorConf)
	if err != nil {
		t.Fatalf("TGSReq: %v", err)
	}
	root, _, err := asn1.Parse(raw)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if root.Class != asn1.ClassApplication || root.Tag != MsgTypeTGSReq {
		t.Fatalf("application tag = %#x/%d", root.Class, root.Tag)
	}
	kids := topLevelFields(t, raw)
	if v, err := kids[1].Int(); err != nil || v != MsgTypeTGSReq {
		t.Fatalf("msg-type = %d err %v", v, err)
	}
	pa := ctxChild(t, kids, 3)
	paSeq, err := pa.Inner()
	if err != nil {
		t.Fatalf("padata seq: %v", err)
	}
	items := mustChildren(t, paSeq)
	if len(items) != 1 {
		t.Fatalf("padata items = %d", len(items))
	}
	entryKids := mustChildren(t, items[0])
	if v, err := entryKids[0].Int(); err != nil || v != PATypeTGSReq {
		t.Fatalf("padata-type = %d err %v", v, err)
	}
	ap := octetInner(t, entryKids[1])
	if ap.Class != asn1.ClassApplication || ap.Tag != MsgTypeAPReq {
		t.Fatalf("AP-REQ tag = %#x/%d", ap.Class, ap.Tag)
	}
	apSeq, err := ap.Inner()
	if err != nil {
		t.Fatalf("AP-REQ seq: %v", err)
	}
	apKids := mustChildren(t, apSeq)
	ticketEl := ctxChild(t, apKids, 3)
	if !bytes.Equal(cipherOf(t, ticketEl), fakeTicket) {
		t.Fatal("AP-REQ must carry the TGT ticket verbatim")
	}
	authEl := ctxChild(t, apKids, 4)
	enc := octetInner(t, authEl)
	encKids := mustChildren(t, enc)
	plain, err := crypto.RC4HMACDecrypt(crypto.UsageTGSAuthenticator, sessionKey, cipherOf(t, encKids[1]))
	if err != nil {
		t.Fatalf("authenticator must decrypt with the TGS session key: %v", err)
	}
	authRoot, _, err := asn1.Parse(plain)
	if err != nil {
		t.Fatalf("authenticator parse: %v", err)
	}
	authKids := mustChildren(t, authRoot)
	if s := principalString(t, ctxChild(t, authKids, 2)); s != "alice" {
		t.Errorf("authenticator cname = %q", s)
	}
	body := bodyElement(t, kids)
	bodyKids := mustChildren(t, body)
	if _, ok := ctxChildOrNil(bodyKids, 1); ok {
		t.Error("TGS-REQ req-body must omit cname")
	}
	if s := principalString(t, ctxChild(t, bodyKids, 3)); s != "cifs/host1.roast.lab" {
		t.Errorf("sname = %q", s)
	}
	etypes := ctxChild(t, bodyKids, 8)
	seq, err := etypes.Inner()
	if err != nil {
		t.Fatalf("etypes: %v", err)
	}
	items2 := mustChildren(t, seq)
	if v, err := items2[0].Int(); err != nil || v != EtypeRC4 {
		t.Errorf("tgs etype = %d err %v", v, err)
	}
}

func TestSplitSPN(t *testing.T) {
	if got := SplitSPN("cifs/host1.roast.lab"); got[0] != "cifs" || got[1] != "host1.roast.lab" || len(got) != 2 {
		t.Errorf("SplitSPN = %v", got)
	}
	if got := SplitSPN("hostonly"); len(got) != 1 || got[0] != "hostonly" {
		t.Errorf("SplitSPN hostonly = %v", got)
	}
	if got := SplitSPN("a/b/c"); len(got) != 3 {
		t.Errorf("SplitSPN a/b/c = %v", got)
	}
}
