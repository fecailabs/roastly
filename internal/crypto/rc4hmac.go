package crypto

import (
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/rc4"
	"encoding/binary"
	"errors"
)

const (
	UsagePreauthTimestamp = 8
	UsageASRepClientKey   = 8
	UsageTGSAuthenticator = 8
	rc4HMACOverhead       = 24
	rc4HMACKeyLength      = 16
)

var (
	ErrKeyLength        = errors.New("crypto: rc4-hmac requires a 16 byte key")
	ErrConfounderLength = errors.New("crypto: rc4-hmac confounder must be 8 bytes")
	ErrShortToken       = errors.New("crypto: rc4-hmac token is shorter than the 24 byte overhead")
	ErrChecksumMismatch = errors.New("crypto: rc4-hmac checksum verification failed")
)

func HMACMD5(key, data []byte) []byte {
	m := hmac.New(md5.New, key)
	m.Write(data)
	return m.Sum(nil)
}

func usageLE(usage uint32) []byte {
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], usage)
	return b[:]
}

func rc4HMACK1(usage uint32, key []byte) []byte {
	return HMACMD5(key, usageLE(usage))
}

func RC4HMACEncrypt(usage uint32, key, plaintext, confounder []byte) ([]byte, error) {
	if len(key) != rc4HMACKeyLength {
		return nil, ErrKeyLength
	}
	conf := confounder
	if conf == nil {
		conf = make([]byte, 8)
		if _, err := rand.Read(conf); err != nil {
			return nil, err
		}
	}
	if len(conf) != 8 {
		return nil, ErrConfounderLength
	}
	k1 := rc4HMACK1(usage, key)
	hm := make([]byte, 0, 8+len(plaintext))
	hm = append(hm, conf...)
	hm = append(hm, plaintext...)
	checksum := HMACMD5(k1, hm)
	k3 := HMACMD5(k1, checksum)
	cipher, err := rc4.NewCipher(k3)
	if err != nil {
		return nil, err
	}
	edata := make([]byte, len(plaintext))
	cipher.XORKeyStream(edata, plaintext)
	out := make([]byte, 0, rc4HMACOverhead+len(plaintext))
	out = append(out, conf...)
	out = append(out, checksum...)
	out = append(out, edata...)
	return out, nil
}

func RC4HMACDecrypt(usage uint32, key, token []byte) ([]byte, error) {
	if len(key) != rc4HMACKeyLength {
		return nil, ErrKeyLength
	}
	if len(token) < rc4HMACOverhead {
		return nil, ErrShortToken
	}
	k1 := rc4HMACK1(usage, key)
	conf := token[:8]
	checksum := token[8:24]
	edata := token[24:]
	k3 := HMACMD5(k1, checksum)
	cipher, err := rc4.NewCipher(k3)
	if err != nil {
		return nil, err
	}
	plain := make([]byte, len(edata))
	cipher.XORKeyStream(plain, edata)
	hm := make([]byte, 0, 8+len(plain))
	hm = append(hm, conf...)
	hm = append(hm, plain...)
	if !hmac.Equal(HMACMD5(k1, hm), checksum) {
		return nil, ErrChecksumMismatch
	}
	return plain, nil
}
