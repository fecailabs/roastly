package fakekdc

import (
	"github.com/fecailabs/roastly/internal/asn1"
	"github.com/fecailabs/roastly/internal/crypto"
	"github.com/fecailabs/roastly/internal/parse"
)

func (s *Server) ticket(parts []string) []byte {
	return asn1.Application(1, asn1.Sequence(
		asn1.CtxInt(0, 5),
		asn1.CtxString(1, s.realm),
		asn1.CtxPrincipalName(2, 2, parts),
		asn1.CtxSequence(3, asn1.CtxInt(0, 23), asn1.CtxOctet(2, pattern(0x42, 32))),
	))
}

func (s *Server) asRepApp(user string, cipher []byte) []byte {
	return asn1.Application(parse.MsgASRep, asn1.Sequence(
		asn1.CtxInt(0, 5),
		asn1.CtxInt(1, parse.MsgASRep),
		asn1.CtxString(2, s.realm),
		asn1.CtxPrincipalName(3, 1, []string{user}),
		asn1.Context(4, s.ticket([]string{"krbtgt", s.realm})),
		asn1.CtxSequence(5, asn1.CtxInt(0, 23), asn1.CtxOctet(2, cipher)),
	))
}

func (s *Server) asRepTGT(user, password string) []byte {
	plain := asn1.Sequence(
		asn1.CtxSequence(0, asn1.CtxInt(0, 23), asn1.CtxOctet(1, sessionKey)),
		asn1.CtxSequence(1, asn1.CtxSequence(0, asn1.CtxInt(0, 0))),
		asn1.CtxTime(3, fixedTime),
	)
	token, err := crypto.RC4HMACEncrypt(crypto.UsageASRepClientKey, crypto.NTHash(password), plain, fixedConf)
	if err != nil {
		return nil
	}
	return s.asRepApp(user, token)
}

func (s *Server) tgsRep(user string, parts []string) []byte {
	return asn1.Application(parse.MsgTGSRep, asn1.Sequence(
		asn1.CtxInt(0, 5),
		asn1.CtxInt(1, parse.MsgTGSRep),
		asn1.CtxString(2, s.realm),
		asn1.CtxPrincipalName(3, 1, []string{user}),
		asn1.Context(4, s.ticket(parts)),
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
