package parse

import (
	"fmt"
	"strings"

	"github.com/fecailabs/roastly/internal/asn1"
)

const (
	MsgASReq    = 10
	MsgASRep    = 11
	MsgTGSReq   = 12
	MsgTGSRep   = 13
	MsgAPReq    = 14
	MsgKRBError = 30
)

const (
	AppTagASRep  = 0x6b
	AppTagTGSRep = 0x6d
	AppTagError  = 0x7e
)

const (
	ErrCodeNone              = 0
	ErrCodeCPrincipalUnknown = 6
	ErrCodeSPrincipalUnknown = 7
	ErrCodeEtypeNoSupp       = 14
	ErrCodeClientRevoked     = 18
	ErrCodePreauthFailed     = 24
	ErrCodePreauthRequired   = 25
	ErrCodePreauthRejected   = 26
)

type Kind int

const (
	KindError Kind = iota
	KindASRep
	KindTGSRep
)

type Reply struct {
	Kind      Kind
	Crealm    string
	Cname     string
	SName     []string
	TicketRaw []byte
	Etype     int
	Kvno      int
	Cipher    []byte
	ErrorCode int
	EText     string
}

func (r *Reply) SPN() string {
	return strings.Join(r.SName, "/")
}

func Parse(data []byte) (*Reply, error) {
	if len(data) == 0 {
		return nil, fmt.Errorf("parse: empty reply")
	}
	appTag := data[0]
	root, _, err := asn1.Parse(data)
	if err != nil {
		return nil, fmt.Errorf("parse: %w", err)
	}
	if root.Class != asn1.ClassApplication || !root.Constructed {
		return nil, fmt.Errorf("parse: reply is not a constructed application element")
	}
	switch appTag {
	case AppTagASRep:
		return parseKDCRep(root, KindASRep, MsgASRep)
	case AppTagTGSRep:
		return parseKDCRep(root, KindTGSRep, MsgTGSRep)
	case AppTagError:
		return parseError(root)
	}
	return nil, fmt.Errorf("parse: unknown application tag 0x%02x", appTag)
}

func fields(root asn1.Element) ([]asn1.Element, error) {
	inner, err := root.Inner()
	if err != nil {
		return nil, err
	}
	return inner.Children()
}

func principalParts(el asn1.Element) ([]string, error) {
	inner, err := el.Inner()
	if err != nil {
		return nil, err
	}
	nameSeq, ok := inner.Find(1)
	if !ok {
		return nil, fmt.Errorf("parse: principal has no name-string field")
	}
	seqBody, err := nameSeq.Inner()
	if err != nil {
		return nil, err
	}
	strs, err := seqBody.Children()
	if err != nil {
		return nil, err
	}
	parts := make([]string, 0, len(strs))
	for _, s := range strs {
		v, err := s.String()
		if err != nil {
			return nil, err
		}
		parts = append(parts, v)
	}
	return parts, nil
}

func principalString(el asn1.Element) (string, error) {
	parts, err := principalParts(el)
	if err != nil {
		return "", err
	}
	return strings.Join(parts, "/"), nil
}

func parseKDCRep(root asn1.Element, kind Kind, wantMsg int) (*Reply, error) {
	kids, err := fields(root)
	if err != nil {
		return nil, err
	}
	rep := &Reply{Kind: kind}
	for _, k := range kids {
		if k.Class != asn1.ClassContext {
			continue
		}
		switch k.Tag {
		case 1:
			v, err := k.Int()
			if err != nil {
				return nil, err
			}
			if int(v) != wantMsg {
				return nil, fmt.Errorf("parse: msg-type %d, want %d", v, wantMsg)
			}
		case 2:
			if rep.Crealm, err = k.String(); err != nil {
				return nil, err
			}
		case 3:
			if rep.Cname, err = principalString(k); err != nil {
				return nil, err
			}
		case 4:
			rep.TicketRaw = k.Content
			if err := ticketSName(k, rep); err != nil {
				return nil, err
			}
		case 5:
			if rep.Etype, rep.Kvno, rep.Cipher, err = encPart(k); err != nil {
				return nil, err
			}
		}
	}
	if rep.Cipher == nil {
		return nil, fmt.Errorf("parse: %s reply has no enc-part", kindName(kind))
	}
	return rep, nil
}

func ticketSName(el asn1.Element, rep *Reply) error {
	app, err := el.Inner()
	if err != nil {
		return err
	}
	body, err := app.Inner()
	if err != nil {
		return err
	}
	sname, ok := body.Find(2)
	if !ok {
		return fmt.Errorf("parse: ticket has no sname")
	}
	rep.SName, err = principalParts(sname)
	return err
}

func encPart(el asn1.Element) (int, int, []byte, error) {
	seq, err := el.Inner()
	if err != nil {
		return 0, 0, nil, err
	}
	kids, err := seq.Children()
	if err != nil {
		return 0, 0, nil, err
	}
	etype := -1
	kvno := -1
	var cipher []byte
	for _, k := range kids {
		if k.Class != asn1.ClassContext {
			continue
		}
		switch k.Tag {
		case 0:
			v, err := k.Int()
			if err != nil {
				return 0, 0, nil, err
			}
			etype = int(v)
		case 1:
			v, err := k.Int()
			if err != nil {
				return 0, 0, nil, err
			}
			kvno = int(v)
		case 2:
			body, err := k.Inner()
			if err != nil {
				return 0, 0, nil, err
			}
			if body.Tag != asn1.TagOctetString {
				return 0, 0, nil, fmt.Errorf("parse: cipher is not an octet string")
			}
			cipher = body.Content
		}
	}
	if etype < 0 || cipher == nil {
		return 0, 0, nil, fmt.Errorf("parse: enc-part lacks etype or cipher")
	}
	return etype, kvno, cipher, nil
}

func parseError(root asn1.Element) (*Reply, error) {
	kids, err := fields(root)
	if err != nil {
		return nil, err
	}
	rep := &Reply{Kind: KindError, ErrorCode: -1}
	for _, k := range kids {
		if k.Class != asn1.ClassContext {
			continue
		}
		switch k.Tag {
		case 1:
			v, err := k.Int()
			if err != nil {
				return nil, err
			}
			if int(v) != MsgKRBError {
				return nil, fmt.Errorf("parse: msg-type %d, want %d", v, MsgKRBError)
			}
		case 6:
			v, err := k.Int()
			if err != nil {
				return nil, err
			}
			rep.ErrorCode = int(v)
		case 8:
			if rep.Cname, err = principalString(k); err != nil {
				return nil, err
			}
		case 10:
			if rep.SName, err = principalParts(k); err != nil {
				return nil, err
			}
		case 11:
			if rep.EText, err = k.String(); err != nil {
				return nil, err
			}
		}
	}
	if rep.ErrorCode < 0 {
		return nil, fmt.Errorf("parse: KRB-ERROR has no error-code")
	}
	return rep, nil
}

func kindName(kind Kind) string {
	switch kind {
	case KindASRep:
		return "AS-REP"
	case KindTGSRep:
		return "TGS-REP"
	}
	return "KRB-ERROR"
}

func ErrorCodeLabel(code int) string {
	switch code {
	case ErrCodeNone:
		return "NONE"
	case ErrCodeCPrincipalUnknown:
		return "PRINCIPAL_UNKNOWN"
	case ErrCodeSPrincipalUnknown:
		return "S_PRINCIPAL_UNKNOWN"
	case ErrCodeEtypeNoSupp:
		return "ETYPE_NOSUPP"
	case ErrCodeClientRevoked:
		return "CLIENT_REVOKED"
	case ErrCodePreauthFailed:
		return "PREAUTH_FAILED"
	case ErrCodePreauthRequired:
		return "PREAUTH_REQUIRED"
	case ErrCodePreauthRejected:
		return "PREAUTH_REJECTED"
	}
	return fmt.Sprintf("KDC_ERR_%d", code)
}

func SessionKeyFromPlain(plain []byte) (int, []byte, error) {
	root, _, err := asn1.Parse(plain)
	if err != nil {
		return 0, nil, fmt.Errorf("parse: enc-kdc-rep-part: %w", err)
	}
	keyEl, ok := root.Find(0)
	if !ok {
		return 0, nil, fmt.Errorf("parse: enc-kdc-rep-part has no key field")
	}
	keySeq, err := keyEl.Inner()
	if err != nil {
		return 0, nil, err
	}
	kids, err := keySeq.Children()
	if err != nil {
		return 0, nil, err
	}
	etype := -1
	var key []byte
	for _, k := range kids {
		if k.Class != asn1.ClassContext {
			continue
		}
		switch k.Tag {
		case 0:
			v, err := k.Int()
			if err != nil {
				return 0, nil, err
			}
			etype = int(v)
		case 1:
			body, err := k.Inner()
			if err != nil {
				return 0, nil, err
			}
			if body.Tag != asn1.TagOctetString {
				return 0, nil, fmt.Errorf("parse: key value is not an octet string")
			}
			key = body.Content
		}
	}
	if etype < 0 || key == nil {
		return 0, nil, fmt.Errorf("parse: key field lacks keytype or keyvalue")
	}
	return etype, key, nil
}
