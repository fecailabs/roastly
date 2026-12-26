package fakekdc

import (
	"bytes"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/fecailabs/roastly/internal/asn1"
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
		reply := s.handle(bytes.Clone(buf[:n]))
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
		case 2:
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
		return s.handleAS(user, paEl)
	}
	return s.handleTGS(user, paEl, body)
}

func (s *Server) userKind(user string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	kind, ok := s.users[user]
	return kind, ok
}

func (s *Server) handleAS(user string, paEl asn1.Element) []byte {
	kind, known := s.userKind(user)
	if !known {
		return s.errorReply(parse.ErrCodeCPrincipalUnknown)
	}
	if kind == KindDisabled {
		return s.errorReply(parse.ErrCodeClientRevoked)
	}
	paType, paValue, hasPA := paOf(paEl)
	if !hasPA {
		if kind == KindNoPre {
			return s.asRepApp(user, asrepCipher)
		}
		return s.errorReply(parse.ErrCodePreauthRequired)
	}
	if paType != request.PATypeEncTimestamp {
		return s.errorReply(parse.ErrCodePreauthFailed)
	}
	if kind == KindNoPre {
		return s.asRepApp(user, asrepCipher)
	}
	s.mu.Lock()
	password, ok := s.passwords[user]
	s.mu.Unlock()
	if !ok || !timestampValid(paValue, password) {
		return s.errorReply(parse.ErrCodePreauthFailed)
	}
	return s.asRepTGT(user, password)
}

func (s *Server) handleTGS(user string, paEl, body asn1.Element) []byte {
	cname, ok := authenticatedUser(paEl)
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
	if parts == nil {
		return s.errorReply(parse.ErrCodeSPrincipalUnknown)
	}
	spn := strings.Join(parts, "/")
	s.mu.Lock()
	known := s.spns[spn]
	s.mu.Unlock()
	if !known {
		return s.errorReply(parse.ErrCodeSPrincipalUnknown)
	}
	return s.tgsRep(user, parts)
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
