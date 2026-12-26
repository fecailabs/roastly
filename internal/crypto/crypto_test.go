package crypto

import (
	"bytes"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rc4"
	"encoding/binary"
	"encoding/hex"
	"testing"
)

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad hex fixture: %v", err)
	}
	return b
}

func TestMD4RFC1320Vectors(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"", "31d6cfe0d16ae931b73c59d7e0c089c0"},
		{"a", "bde52cb31de33e46245e05fbdbd6fb24"},
		{"abc", "a448017aaf21d8525fc10ae87aa6729d"},
		{"message digest", "d9130a8164549fe818874806e1c7014b"},
	}
	for _, c := range cases {
		got := hex.EncodeToString(MD4([]byte(c.in)))
		if got != c.want {
			t.Errorf("MD4(%q) = %s want %s", c.in, got, c.want)
		}
	}
}

func TestMD4LongInput(t *testing.T) {
	msg := bytes.Repeat([]byte("abcdefghijklmnopqrstuvwxyz"), 100)
	sum := MD4(msg)
	if len(sum) != 16 {
		t.Fatalf("digest length %d", len(sum))
	}
	if bytes.Equal(sum, MD4(append(append([]byte{}, msg...), 0x00))) {
		t.Error("different inputs produced equal digests")
	}
}

func TestNTHashKnownValues(t *testing.T) {
	if got := hex.EncodeToString(NTHash("")); got != "31d6cfe0d16ae931b73c59d7e0c089c0" {
		t.Errorf("NT hash of empty password = %s", got)
	}
	if got := hex.EncodeToString(NTHash("password")); got != "8846f7eaee8fb117ad06bdd830b7586c" {
		t.Errorf("NT hash of 'password' = %s", got)
	}
	if got := hex.EncodeToString(NTHash("foo")); got != "ac8e657f83df82beea5d43bdaf7800cc" {
		t.Errorf("NT hash of 'foo' (RFC 4757 key) = %s", got)
	}
}

func rc4HMACReference(usage uint32, key, plaintext, confounder []byte) []byte {
	var ub [4]byte
	binary.LittleEndian.PutUint32(ub[:], usage)
	k1 := hmac.New(md5.New, key)
	k1.Write(ub[:])
	k1sum := k1.Sum(nil)
	hm := append(append([]byte{}, confounder...), plaintext...)
	sum := hmac.New(md5.New, k1sum)
	sum.Write(hm)
	checksum := sum.Sum(nil)
	k3 := hmac.New(md5.New, k1sum)
	k3.Write(checksum)
	c, _ := rc4.NewCipher(k3.Sum(nil))
	edata := make([]byte, len(plaintext))
	c.XORKeyStream(edata, plaintext)
	return append(append(append([]byte{}, confounder...), checksum...), edata...)
}

func TestRC4HMACKnownAnswer(t *testing.T) {
	key := mustHex(t, "8846f7eaee8fb117ad06bdd830b7586c")
	conf := mustHex(t, "0011223344556677")
	plain := []byte("the quick brown fox jumps over the lazy dog")
	got, err := RC4HMACEncrypt(UsagePreauthTimestamp, key, plain, conf)
	if err != nil {
		t.Fatalf("RC4HMACEncrypt: %v", err)
	}
	want := rc4HMACReference(UsagePreauthTimestamp, key, plain, conf)
	if !bytes.Equal(got, want) {
		t.Fatalf("encrypt mismatch:\n got %x\nwant %x", got, want)
	}
	if gotHex, wantHex := hex.EncodeToString(got), "0011223344556677935d6d10ccf05276f5a62b37f59266b605b35f720f1bdb4d6180e1b3b7a6278cfdb588868c9f45da4b2b70d55ece9915403f3d93d4321a8fb77eec"; gotHex != wantHex {
		t.Errorf("pinned rc4-hmac vector mismatch:\n got %s\nwant %s", gotHex, wantHex)
	}
	back, err := RC4HMACDecrypt(UsagePreauthTimestamp, key, got)
	if err != nil {
		t.Fatalf("RC4HMACDecrypt: %v", err)
	}
	if !bytes.Equal(back, plain) {
		t.Errorf("round trip plaintext = %q", back)
	}
}

func TestRC4HMACDecryptRejects(t *testing.T) {
	key := NTHash("password123")
	token, err := RC4HMACEncrypt(UsagePreauthTimestamp, key, []byte("payload"), []byte{1, 2, 3, 4, 5, 6, 7, 8})
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	if _, err := RC4HMACDecrypt(UsagePreauthTimestamp, key, token[:20]); err == nil {
		t.Error("short token should be rejected")
	}
	tampered := append([]byte{}, token...)
	tampered[24] ^= 0x01
	if _, err := RC4HMACDecrypt(UsagePreauthTimestamp, key, tampered); err == nil {
		t.Error("tampered ciphertext should fail checksum")
	}
	tamperedSum := append([]byte{}, token...)
	tamperedSum[10] ^= 0x01
	if _, err := RC4HMACDecrypt(UsagePreauthTimestamp, key, tamperedSum); err == nil {
		t.Error("tampered checksum should fail verification")
	}
	if _, err := RC4HMACDecrypt(UsagePreauthTimestamp, key, token); err != nil {
		t.Errorf("untampered token should decrypt: %v", err)
	}
	otherKey := NTHash("otherpass")
	if _, err := RC4HMACDecrypt(UsagePreauthTimestamp, otherKey, token); err == nil {
		t.Error("wrong key should fail checksum")
	}
	if _, err := RC4HMACDecrypt(1, key, token); err == nil {
		t.Error("wrong key usage should fail checksum")
	}
	if _, err := RC4HMACEncrypt(8, make([]byte, 15), []byte("x"), nil); err == nil {
		t.Error("short key should be rejected")
	}
	if _, err := RC4HMACEncrypt(8, key, []byte("x"), make([]byte, 9)); err == nil {
		t.Error("bad confounder length should be rejected")
	}
}

func TestRC4HMACEncryptRandomConfounder(t *testing.T) {
	key := NTHash("password123")
	a, err := RC4HMACEncrypt(UsagePreauthTimestamp, key, []byte("payload"), nil)
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	b, err := RC4HMACEncrypt(UsagePreauthTimestamp, key, []byte("payload"), nil)
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	if bytes.Equal(a, b) {
		t.Error("random confounders should produce distinct tokens")
	}
	if _, err := RC4HMACDecrypt(UsagePreauthTimestamp, key, b); err != nil {
		t.Errorf("random-confounder token must still decrypt: %v", err)
	}
}
