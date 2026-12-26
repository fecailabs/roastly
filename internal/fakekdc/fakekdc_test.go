package fakekdc

import (
	"bytes"
	"testing"
	"time"

	"github.com/fecailabs/roastly/internal/crypto"
	"github.com/fecailabs/roastly/internal/kdc"
	"github.com/fecailabs/roastly/internal/parse"
	"github.com/fecailabs/roastly/internal/request"
)

const testRealm = "ROAST.LAB"

func startTestServer(t *testing.T) *Server {
	t.Helper()
	users := map[string]string{
		"alice": KindPreauth,
		"carol": KindNoPre,
		"dave":  KindDisabled,
	}
	passwords := map[string]string{"alice": "password123"}
	s, err := Start(testRealm, users, passwords, []string{"cifs/host1.roast.lab", "HTTP/host2.roast.lab"})
	if err != nil {
		t.Fatalf("start fake kdc: %v", err)
	}
	t.Cleanup(s.Close)
	return s
}

func exchange(t *testing.T, s *Server, msg []byte) []byte {
	t.Helper()
	host, port, err := kdc.SplitHostPort(s.Addr())
	if err != nil {
		t.Fatalf("addr: %v", err)
	}
	reply, err := kdc.Exchange(host, port, 3*time.Second, msg)
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}
	return reply
}

func TestUserenumFlowMapsCodes(t *testing.T) {
	s := startTestServer(t)
	fixed := time.Date(2026, 6, 7, 8, 9, 10, 0, time.UTC)

	rep, err := parse.Parse(exchange(t, s, request.ASReqNoPreAuth("carol", testRealm, []int{23}, 1, fixed)))
	if err != nil {
		t.Fatalf("carol: %v", err)
	}
	if rep.Kind != parse.KindASRep || rep.Etype != 23 || rep.Cname != "carol" {
		t.Fatalf("carol reply = kind %v etype %d cname %q", rep.Kind, rep.Etype, rep.Cname)
	}
	if !bytes.Equal(rep.Cipher, asrepCipher) {
		t.Fatal("canned as-rep cipher mismatch")
	}

	for _, c := range []struct {
		user string
		code int
	}{
		{"alice", parse.ErrCodePreauthRequired},
		{"nobody", parse.ErrCodeCPrincipalUnknown},
		{"dave", parse.ErrCodeClientRevoked},
	} {
		rep, err := parse.Parse(exchange(t, s, request.ASReqNoPreAuth(c.user, testRealm, []int{23}, 2, fixed)))
		if err != nil {
			t.Fatalf("%s: %v", c.user, err)
		}
		if rep.Kind != parse.KindError || rep.ErrorCode != c.code {
			t.Fatalf("%s: kind %v code %d (%s)", c.user, rep.Kind, rep.ErrorCode, parse.ErrorCodeLabel(rep.ErrorCode))
		}
	}
}

func TestKerberoastFlowIssuesCannedTGS(t *testing.T) {
	s := startTestServer(t)
	fixed := time.Date(2026, 6, 7, 8, 9, 10, 0, time.UTC)

	key := crypto.NTHash("password123")
	reply, err := request.ASReqPreAuth("alice", testRealm, key, []int{23}, 3, fixed, fixedConf)
	if err != nil {
		t.Fatalf("build as-req: %v", err)
	}
	rep, err := parse.Parse(exchange(t, s, reply))
	if err != nil {
		t.Fatalf("as-rep: %v", err)
	}
	if rep.Kind != parse.KindASRep {
		t.Fatalf("kind = %v", rep.Kind)
	}
	plain, err := crypto.RC4HMACDecrypt(crypto.UsageASRepClientKey, key, rep.Cipher)
	if err != nil {
		t.Fatalf("as-rep decrypt: %v", err)
	}
	_, session, err := parse.SessionKeyFromPlain(plain)
	if err != nil {
		t.Fatalf("session key: %v", err)
	}
	if !bytes.Equal(session, sessionKey) {
		t.Fatalf("session key = %x want %x", session, sessionKey)
	}

	tgt := request.TGT{Realm: rep.Crealm, Raw: rep.TicketRaw, SessionKey: session, SessionEtype: 23}
	tgs, err := request.TGSReq(testRealm, "alice", "cifs/host1.roast.lab", tgt, []int{23}, 4, fixed, fixedConf)
	if err != nil {
		t.Fatalf("build tgs-req: %v", err)
	}
	trep, err := parse.Parse(exchange(t, s, tgs))
	if err != nil {
		t.Fatalf("tgs-rep: %v", err)
	}
	if trep.Kind != parse.KindTGSRep || trep.SPN() != "cifs/host1.roast.lab" || trep.Cname != "alice" {
		t.Fatalf("tgs rep = kind %v spn %q cname %q", trep.Kind, trep.SPN(), trep.Cname)
	}
	if !bytes.Equal(trep.Cipher, tgsCipher) {
		t.Fatal("canned tgs cipher mismatch")
	}

	unknownTGS, err := request.TGSReq(testRealm, "alice", "ldap/nohost.roast.lab", tgt, []int{23}, 5, fixed, fixedConf)
	if err != nil {
		t.Fatalf("build unknown tgs-req: %v", err)
	}
	urep, err := parse.Parse(exchange(t, s, unknownTGS))
	if err != nil {
		t.Fatalf("unknown spn: %v", err)
	}
	if urep.Kind != parse.KindError || urep.ErrorCode != parse.ErrCodeSPrincipalUnknown {
		t.Fatalf("unknown spn: kind %v code %d", urep.Kind, urep.ErrorCode)
	}
}

func TestKerberoastFlowRejectsWrongPassword(t *testing.T) {
	s := startTestServer(t)
	fixed := time.Date(2026, 6, 7, 8, 9, 10, 0, time.UTC)
	reply, err := request.ASReqPreAuth("alice", testRealm, crypto.NTHash("wrongpass"), []int{23}, 6, fixed, fixedConf)
	if err != nil {
		t.Fatalf("build as-req: %v", err)
	}
	rep, err := parse.Parse(exchange(t, s, reply))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if rep.Kind != parse.KindError || rep.ErrorCode != parse.ErrCodePreauthFailed {
		t.Fatalf("kind %v code %d (%s)", rep.Kind, rep.ErrorCode, parse.ErrorCodeLabel(rep.ErrorCode))
	}
}

func TestNopreWithPreauthStillRoastable(t *testing.T) {
	s := startTestServer(t)
	fixed := time.Date(2026, 6, 7, 8, 9, 10, 0, time.UTC)
	rep, err := parse.Parse(exchange(t, s, request.ASReqNoPreAuth("carol", testRealm, []int{23}, 7, fixed)))
	if err != nil {
		t.Fatalf("carol: %v", err)
	}
	if rep.Kind != parse.KindASRep {
		t.Fatalf("kind = %v", rep.Kind)
	}
}
