package roast

import (
	"encoding/hex"
	"errors"
	"fmt"
)

const (
	StatusRoastable   = "roastable"
	StatusValid       = "valid"
	StatusUnknown     = "unknown"
	StatusDisabled    = "disabled"
	StatusBadPassword = "badpassword"
	StatusSPNUnknown  = "spn-unknown"
	StatusError       = "error"
)

var ErrShortRC4Cipher = errors.New("roast: rc4-hmac cipher needs at least 17 bytes to split checksum and data")

type Result struct {
	Mode   string `json:"mode"`
	User   string `json:"user"`
	Realm  string `json:"realm"`
	SPN    string `json:"spn,omitempty"`
	Status string `json:"status"`
	Detail string `json:"detail,omitempty"`
	Etype  int    `json:"etype,omitempty"`
	Hash   string `json:"hash,omitempty"`
}

func IsFinding(status string) bool {
	return status == StatusRoastable || status == StatusValid
}

func rc4Parts(cipher []byte) (string, string, error) {
	if len(cipher) < 17 {
		return "", "", ErrShortRC4Cipher
	}
	return hex.EncodeToString(cipher[:16]), hex.EncodeToString(cipher[16:]), nil
}

func FormatASRepHash(user, realm string, etype int, cipher []byte) (string, error) {
	if etype == 23 {
		sum, data, err := rc4Parts(cipher)
		if err != nil {
			return "", err
		}
		return fmt.Sprintf("$krb5asrep$23$%s@%s:%s$%s", user, realm, sum, data), nil
	}
	if len(cipher) == 0 {
		return "", ErrShortRC4Cipher
	}
	return fmt.Sprintf("$krb5asrep$%d$%s@%s:%s", etype, user, realm, hex.EncodeToString(cipher)), nil
}

func FormatTGSRepHash(user, realm, spn string, etype int, cipher []byte) (string, error) {
	if etype == 23 {
		sum, data, err := rc4Parts(cipher)
		if err != nil {
			return "", err
		}
		return fmt.Sprintf("$krb5tgs$23$*%s$%s$%s$*%s$%s", user, realm, spn, sum, data), nil
	}
	if len(cipher) == 0 {
		return "", ErrShortRC4Cipher
	}
	return fmt.Sprintf("$krb5tgs$%d$*%s$%s$%s$*%s", etype, user, realm, spn, hex.EncodeToString(cipher)), nil
}
