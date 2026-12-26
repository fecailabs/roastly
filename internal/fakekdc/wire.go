package fakekdc

import (
	"github.com/fecailabs/roastly/internal/asn1"
	"github.com/fecailabs/roastly/internal/crypto"
	"github.com/fecailabs/roastly/internal/request"
)

func paOf(paEl asn1.Element) (int, []byte, bool) {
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
	value, err := octetBytes(entryKids[1])
	if err != nil {
		return 0, nil, false
	}
	return int(paType), value, true
}

func timestampValid(encData []byte, password string) bool {
	root, _, err := asn1.Parse(encData)
	if err != nil {
		return false
	}
	cipherEl, ok := root.Find(2)
	if !ok {
		return false
	}
	token, err := octetBytes(cipherEl)
	if err != nil {
		return false
	}
	_, err = crypto.RC4HMACDecrypt(crypto.UsagePreauthTimestamp, crypto.NTHash(password), token)
	return err == nil
}

func authenticatedUser(paEl asn1.Element) (string, bool) {
	paType, paValue, hasPA := paOf(paEl)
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
	token, err := octetBytes(cipherEl)
	if err != nil {
		return "", false
	}
	plain, err := crypto.RC4HMACDecrypt(crypto.UsageTGSAuthenticator, sessionKey, token)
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

func octetBytes(el asn1.Element) ([]byte, error) {
	body, err := el.Inner()
	if err != nil {
		return nil, err
	}
	if body.Tag != asn1.TagOctetString {
		return nil, asn1.ErrNotString
	}
	return body.Content, nil
}
