package fakekdc

import (
	"net"
	"sync"
	"time"

	"github.com/fecailabs/roastly/internal/asn1"
	"github.com/fecailabs/roastly/internal/crypto"
	"github.com/fecailabs/roastly/internal/kdc"
	"github.com/fecailabs/roastly/internal/parse"
	"github.com/fecailabs/roastly/internal/request"
)

const (
	KindPreauth  = "preauth"
	KindNoPre    = "nopre"
	KindDisabled = "disabled"
)

var (
	sessionKey  = pattern(0x70, 16)
	asrepCipher = append(pattern(0xa0, 16), pattern(0xc0, 16)...)
	tgsCipher   = append(pattern(0x90, 16), pattern(0xb0, 24)...)
	fixedConf   = pattern(0x30, 8)
	fixedTime   = time.Date(2026, 6, 7, 8, 9, 10, 0, time.UTC)
)

type Server struct {
	mu        sync.Mutex
	realm     string
	users     map[string]string
	passwords map[string]string
	spns      map[string]bool
	tcpLn     net.Listener
	udp       net.PacketConn
}

func Start(realm string, users map[string]string, passwords map[string]string, spns []string) (*Server, error) {
	tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	udp, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		_ = tcpLn.Close()
		return nil, err
	}
	s := &Server{
		realm:     realm,
		users:     users,
		passwords: passwords,
		spns:      map[string]bool{},
		tcpLn:     tcpLn,
		udp:       udp,
	}
	for _, spn := range spns {
		s.spns[spn] = true
	}
	go s.serveTCP()
	go s.serveUDP()
	return s, nil
}

func (s *Server) Addr() string {
	return s.tcpLn.Addr().String()
}

func (s *Server) Close() {
	_ = s.tcpLn.Close()
	_ = s.udp.Close()
}

func (s *Server) serveTCP() {
	for {
		conn, err := s.tcpLn.Accept()
		if err != nil {
			return
		}
		go func() {
			defer conn.Close()
			for {
				msg, err := kdc.ReadFrame(conn)
				if err != nil {
					return
				}
				reply := s.handle(msg)
				if reply == nil {
					continue
				}
				if err := kdc.WriteFrame(conn, reply); err != nil {
					return
				}
			}
		}()
	}
}

func (s *Server) serveUDP() {
	buf := make([]byte, 65535)
	for {
		n, addr, err := s.udp.ReadFrom(buf)
		if err != nil {
			return
		}
		reply := s.handle(copyBytes(buf[:n]))
		if reply == nil {
			continue
		}
		if _, err := s.udp.WriteTo(reply, addr); err != nil {
			return
		}
	}
}

func (s *Server) handle(msg []byte) []byte {
	root, _, err := asn1.Parse(msg)
	if err != nil {
		return nil
	}
	kids, err := fieldsOf(root)
	if err != nil {
		return nil
	}
	msgType := 0
	var paEl, bodyEl asn1.Element
	for _, k := range kids {
		if k.Class != asn1.ClassContext {
			continue
		}
		switch k.Tag {
		case 1:
			v, err := k.Int()
			if err != nil {
				return nil
			}
			msgType = int(v)
		case 3:
			paEl = k
		case 4:
			bodyEl = k
		}
	}
	if msgType != request.MsgTypeASReq && msgType != request.MsgTypeTGSReq {
		return nil
	}
	body, err := bodyEl.Inner()
	if err != nil {
		return nil
	}
	user := ""
	if cnameEl, ok := body.Find(1); ok {
		user = firstPrincipalPart(cnameEl)
	}
	if msgType == request.MsgTypeASReq {
		s.mu.Lock()
		kind, known := s.users[user]
		s.mu.Unlock()
		if !known {
			return s.errorReply(parse.ErrCodeCPrincipalUnknown)
		}
		if kind == KindDisabled {
			return s.errorReply(parse.ErrCodeClientRevoked)
		}
		return s.handleAS(user, kind, paEl)
	}
	return s.handleTGS(user, paEl, body)
}

func (s *Server) handleAS(user, kind string, paEl asn1.Element) []byte {
	paType, paValue, hasPA := s.paOf(paEl)
	if !hasPA {
		if kind == KindNoPre {
			return s.asRepApp(user, 23, asrepCipher)
		}
		return s.errorReply(parse.ErrCodePreauthRequired)
	}
	if paType != request.PATypeEncTimestamp {
		return s.errorReply(parse.ErrCodePreauthFailed)
	}
	if kind == KindNoPre {
		return s.asRepApp(user, 23, asrepCipher)
	}
	s.mu.Lock()
	password, ok := s.passwords[user]
	s.mu.Unlock()
	if !ok || !s.checkTimestamp(paValue, password) {
		return s.errorReply(parse.ErrCodePreauthFailed)
	}
	return s.asRepTGT(user, password)
}

func (s *Server) handleTGS(user string, paEl, body asn1.Element) []byte {
	cname, ok := s.authenticatedUser(paEl)
	if !ok {
		return s.errorReply(parse.ErrCodePreauthFailed)
	}
	if cname != "" {
		user = cname
	}
	snameEl, ok := body.Find(3)
	if !ok {
		return s.errorReply(parse.ErrCodeSPrincipalUnknown)
	}
	parts := principalParts(snameEl)
	spn := ""
	for i, p := range parts {
		if i > 0 {
			spn += "/"
		}
		spn += p
	}
	s.mu.Lock()
	known := s.spns[spn]
	s.mu.Unlock()
	if !known {
		return s.errorReply(parse.ErrCodeSPrincipalUnknown)
	}
	return s.tgsRep(user, parts)
}

func (s *Server) paOf(paEl asn1.Element) (int, []byte, bool) {
	if paEl.Tag != 3 {
		return 0, nil, false
	}
	seq, err := paEl.Inner()
	if err != nil {
		return 0, nil, false
	}
	kids, err := seq.Children()
	if err != nil || len(kids) == 0 {
		return 0, nil, false
	}
	entryKids, err := kids[0].Children()
	if err != nil || len(entryKids) < 2 {
		return 0, nil, false
	}
	paType, err := entryKids[0].Int()
	if err != nil {
		return 0, nil, false
	}
	os, err := entryKids[1].Inner()
	if err != nil || os.Tag != asn1.TagOctetString {
		return 0, nil, false
	}
	return int(paType), os.Content, true
}

func (s *Server) checkTimestamp(encData []byte, password string) bool {
	root, _, err := asn1.Parse(encData)
	if err != nil {
		return false
	}
	cipherEl, ok := root.Find(2)
	if !ok {
		return false
	}
	os, err := cipherEl.Inner()
	if err != nil || os.Tag != asn1.TagOctetString {
		return false
	}
	key := crypto.NTHash(password)
	_, err = crypto.RC4HMACDecrypt(crypto.UsagePreauthTimestamp, key, os.Content)
	return err == nil
}

func (s *Server) authenticatedUser(paEl asn1.Element) (string, bool) {
	paType, paValue, hasPA := s.paOf(paEl)
	if !hasPA || paType != request.PATypeTGSReq {
		return "", false
	}
	ap, _, err := asn1.Parse(paValue)
	if err != nil {
		return "", false
	}
	seq, err := ap.Inner()
	if err != nil {
		return "", false
	}
	kids, err := seq.Children()
	if err != nil {
		return "", false
	}
	var authEl asn1.Element
	found := false
	for _, k := range kids {
		if k.Class == asn1.ClassContext && k.Tag == 4 {
			authEl = k
			found = true
		}
	}
	if !found {
		return "", false
	}
	enc, err := authEl.Inner()
	if err != nil {
		return "", false
	}
	encRoot, _, err := asn1.Parse(enc.Content)
	if err != nil {
		return "", false
	}
	cipherEl, ok := encRoot.Find(2)
	if !ok {
		return "", false
	}
	os, err := cipherEl.Inner()
	if err != nil || os.Tag != asn1.TagOctetString {
		return "", false
	}
	plain, err := crypto.RC4HMACDecrypt(crypto.UsageTGSAuthenticator, sessionKey, os.Content)
	if err != nil {
		return "", false
	}
	authRoot, _, err := asn1.Parse(plain)
	if err != nil {
		return "", false
	}
	cnameEl, ok := authRoot.Find(2)
	if !ok {
		return "", false
	}
	return firstPrincipalPart(cnameEl), true
}

func (s *Server) krbtgtTicket() []byte {
	return asn1.Application(1, asn1.Sequence(
		asn1.CtxInt(0, 5),
		asn1.CtxString(1, s.realm),
		asn1.CtxPrincipalName(2, 2, []string{"krbtgt", s.realm}),
		asn1.CtxSequence(3, asn1.CtxInt(0, 23), asn1.CtxOctet(2, pattern(0x42, 32))),
	))
}

func (s *Server) serviceTicket(parts []string) []byte {
	return asn1.Application(1, asn1.Sequence(
		asn1.CtxInt(0, 5),
		asn1.CtxString(1, s.realm),
		asn1.CtxPrincipalName(2, 2, parts),
		asn1.CtxSequence(3, asn1.CtxInt(0, 23), asn1.CtxOctet(2, pattern(0x42, 32))),
	))
}

func (s *Server) asRepApp(user string, etype int, cipher []byte) []byte {
	return asn1.Application(parse.MsgASRep, asn1.Sequence(
		asn1.CtxInt(0, 5),
		asn1.CtxInt(1, parse.MsgASRep),
		asn1.CtxString(2, s.realm),
		asn1.CtxPrincipalName(3, 1, []string{user}),
		asn1.Context(4, s.krbtgtTicket()),
		asn1.CtxSequence(5, asn1.CtxInt(0, int64(etype)), asn1.CtxOctet(2, cipher)),
	))
}

func (s *Server) asRepTGT(user, password string) []byte {
	plain := asn1.Sequence(
		asn1.CtxSequence(0, asn1.CtxInt(0, 23), asn1.CtxOctet(1, sessionKey)),
		asn1.CtxSequence(1, asn1.CtxSequence(0, asn1.CtxInt(0, 0))),
		asn1.CtxTime(3, fixedTime),
	)
	key := crypto.NTHash(password)
	token, err := crypto.RC4HMACEncrypt(crypto.UsageASRepClientKey, key, plain, fixedConf)
	if err != nil {
		return nil
	}
	return s.asRepApp(user, 23, token)
}

func (s *Server) tgsRep(user string, parts []string) []byte {
	return asn1.Application(parse.MsgTGSRep, asn1.Sequence(
		asn1.CtxInt(0, 5),
		asn1.CtxInt(1, parse.MsgTGSRep),
		asn1.CtxString(2, s.realm),
		asn1.CtxPrincipalName(3, 1, []string{user}),
		asn1.Context(4, s.serviceTicket(parts)),
		asn1.CtxSequence(5, asn1.CtxInt(0, 23), asn1.CtxOctet(2, tgsCipher)),
	))
}

func (s *Server) errorReply(code int) []byte {
	return asn1.Application(parse.MsgKRBError, asn1.Sequence(
		asn1.CtxInt(0, 5),
		asn1.CtxInt(1, parse.MsgKRBError),
		asn1.CtxTime(4, fixedTime),
		asn1.CtxInt(5, 0),
		asn1.CtxInt(6, int64(code)),
		asn1.CtxString(11, parse.ErrorCodeLabel(code)),
	))
}

func fieldsOf(root asn1.Element) ([]asn1.Element, error) {
	inner, err := root.Inner()
	if err != nil {
		return nil, err
	}
	return inner.Children()
}

func principalParts(el asn1.Element) []string {
	inner, err := el.Inner()
	if err != nil {
		return nil
	}
	nameSeq, ok := inner.Find(1)
	if !ok {
		return nil
	}
	seqBody, err := nameSeq.Inner()
	if err != nil {
		return nil
	}
	strs, err := seqBody.Children()
	if err != nil {
		return nil
	}
	parts := make([]string, 0, len(strs))
	for _, s := range strs {
		v, err := s.String()
		if err != nil {
			return nil
		}
		parts = append(parts, v)
	}
	return parts
}

func firstPrincipalPart(el asn1.Element) string {
	parts := principalParts(el)
	if len(parts) == 0 {
		return ""
	}
	return parts[0]
}

func pattern(start byte, n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = start + byte(i)
	}
	return out
}

func copyBytes(b []byte) []byte {
	out := make([]byte, len(b))
	copy(out, b)
	return out
}
