package request

import (
	"strings"
	"time"

	"github.com/fecailabs/roastly/internal/asn1"
	"github.com/fecailabs/roastly/internal/crypto"
)

const (
	MsgTypeASReq  = 10
	MsgTypeTGSReq = 12
	MsgTypeAPReq  = 14

	NameTypePrincipal = 1
	NameTypeService   = 2
	NameTypeUnknown   = 0

	PATypeEncTimestamp = 2
	PATypeTGSReq       = 1

	EtypeRC4    = 23
	EtypeAES128 = 17
	EtypeAES256 = 18

	kdcOptionBits = 0x60000000
)

type TGT struct {
	Realm        string
	Raw          []byte
	SessionKey   []byte
	SessionEtype int
}

func etypeList(etypes []int) []byte {
	items := make([][]byte, 0, len(etypes))
	for _, e := range etypes {
		items = append(items, asn1.Int(int64(e)))
	}
	return asn1.CtxSequence(8, items...)
}

func kdcOptions() []byte {
	return asn1.CtxBitString(0, 0, []byte{
		byte((kdcOptionBits >> 24) & 0xff),
		byte((kdcOptionBits >> 16) & 0xff),
		byte((kdcOptionBits >> 8) & 0xff),
		byte(kdcOptionBits & 0xff),
	})
}

func snameForRealm(realm string) []byte {
	return asn1.CtxPrincipalName(3, NameTypeService, []string{"krbtgt", realm})
}

func SplitSPN(spn string) []string {
	parts := strings.Split(spn, "/")
	if len(parts) < 2 {
		return []string{spn}
	}
	return parts
}

func spnName(spn string) []byte {
	parts := SplitSPN(spn)
	nameType := NameTypeUnknown
	if len(parts) >= 2 {
		nameType = NameTypeService
	}
	return asn1.CtxPrincipalName(3, nameType, parts)
}

func buildKDCReq(msgType int, padata []byte, body [][]byte) []byte {
	children := [][]byte{
		asn1.CtxInt(1, 5),
		asn1.CtxInt(2, int64(msgType)),
	}
	if padata != nil {
		children = append(children, asn1.CtxSequence(3, padata))
	}
	children = append(children, asn1.CtxSequence(4, body...))
	return asn1.Application(byte(msgType), asn1.Sequence(children...))
}

func reqBody(realm string, cname, sname []byte, now time.Time, nonce uint32, etypes []int) [][]byte {
	body := [][]byte{kdcOptions()}
	if cname != nil {
		body = append(body, cname)
	}
	return append(body,
		asn1.CtxString(2, realm),
		sname,
		asn1.CtxTime(5, now.Add(24*time.Hour)),
		asn1.CtxInt(7, int64(nonce)),
		etypeList(etypes),
	)
}

func ASReqNoPreAuth(user, realm string, etypes []int, nonce uint32, now time.Time) []byte {
	cname := asn1.CtxPrincipalName(1, NameTypePrincipal, []string{user})
	return buildKDCReq(MsgTypeASReq, nil, reqBody(realm, cname, snameForRealm(realm), now, nonce, etypes))
}

func encryptedData(etype int, cipher []byte) []byte {
	return asn1.Sequence(
		asn1.CtxInt(0, int64(etype)),
		asn1.CtxOctet(2, cipher),
	)
}

func paData(paType int, value []byte) []byte {
	return asn1.Sequence(
		asn1.CtxInt(1, int64(paType)),
		asn1.CtxOctet(2, value),
	)
}

func PAEncTimestamp(key []byte, now time.Time, confounder []byte) ([]byte, error) {
	plain := asn1.Sequence(asn1.CtxTime(0, now))
	token, err := crypto.RC4HMACEncrypt(crypto.UsagePreauthTimestamp, key, plain, confounder)
	if err != nil {
		return nil, err
	}
	return encryptedData(EtypeRC4, token), nil
}

func ASReqPreAuth(user, realm string, key []byte, etypes []int, nonce uint32, now time.Time, confounder []byte) ([]byte, error) {
	value, err := PAEncTimestamp(key, now, confounder)
	if err != nil {
		return nil, err
	}
	cname := asn1.CtxPrincipalName(1, NameTypePrincipal, []string{user})
	return buildKDCReq(MsgTypeASReq, paData(PATypeEncTimestamp, value), reqBody(realm, cname, snameForRealm(realm), now, nonce, etypes)), nil
}

func Authenticator(realm, user string, now time.Time, sessionKey, confounder []byte) ([]byte, error) {
	plain := asn1.Sequence(
		asn1.CtxInt(0, 5),
		asn1.CtxString(1, realm),
		asn1.CtxPrincipalName(2, NameTypePrincipal, []string{user}),
		asn1.CtxInt(3, int64(now.Nanosecond()/1000)),
		asn1.CtxTime(5, now),
	)
	token, err := crypto.RC4HMACEncrypt(crypto.UsageTGSAuthenticator, sessionKey, plain, confounder)
	if err != nil {
		return nil, err
	}
	return encryptedData(EtypeRC4, token), nil
}

func apReq(realm, user string, tgt TGT, now time.Time, confounder []byte) ([]byte, error) {
	auth, err := Authenticator(realm, user, now, tgt.SessionKey, confounder)
	if err != nil {
		return nil, err
	}
	return asn1.Application(MsgTypeAPReq, asn1.Sequence(
		asn1.CtxInt(0, 5),
		asn1.CtxInt(1, MsgTypeAPReq),
		asn1.CtxBitString(2, 0, []byte{0x00, 0x00, 0x00, 0x00}),
		asn1.CtxOctet(3, tgt.Raw),
		asn1.CtxOctet(4, auth),
	)), nil
}

func TGSReq(realm, user, spn string, tgt TGT, etypes []int, nonce uint32, now time.Time, confounder []byte) ([]byte, error) {
	pa, err := apReq(realm, user, tgt, now, confounder)
	if err != nil {
		return nil, err
	}
	body := reqBody(realm, nil, spnName(spn), now, nonce, etypes)
	return buildKDCReq(MsgTypeTGSReq, paData(PATypeTGSReq, pa), body), nil
}
