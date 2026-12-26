package crypto

import (
	"encoding/binary"
	"unicode/utf16"
)

var (
	md4Shift1 = [4]uint{3, 7, 11, 19}
	md4Shift2 = [4]uint{3, 5, 9, 13}
	md4Shift3 = [4]uint{3, 9, 11, 15}
	md4Round3 = [16]int{0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15}
)

func rol32(x uint32, n uint) uint32 {
	return x<<n | x>>(32-n)
}

func md4F(x, y, z uint32) uint32 { return (x & y) | (^x & z) }
func md4G(x, y, z uint32) uint32 { return (x & y) | (x & z) | (y & z) }
func md4H(x, y, z uint32) uint32 { return x ^ y ^ z }

func MD4(data []byte) []byte {
	h := [4]uint32{0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476}
	bitLen := uint64(len(data)) * 8
	msg := make([]byte, 0, len(data)+73)
	msg = append(msg, data...)
	msg = append(msg, 0x80)
	for len(msg)%64 != 56 {
		msg = append(msg, 0x00)
	}
	var tail [8]byte
	binary.LittleEndian.PutUint64(tail[:], bitLen)
	msg = append(msg, tail[:]...)
	for off := 0; off < len(msg); off += 64 {
		var x [16]uint32
		for i := 0; i < 16; i++ {
			x[i] = binary.LittleEndian.Uint32(msg[off+i*4 : off+i*4+4])
		}
		a, b, c, d := h[0], h[1], h[2], h[3]
		for i := 0; i < 16; i++ {
			a = rol32(a+md4F(b, c, d)+x[i], md4Shift1[i%4])
			a, b, c, d = d, a, b, c
		}
		for i := 0; i < 4; i++ {
			for j := 0; j < 4; j++ {
				a = rol32(a+md4G(b, c, d)+x[(4*j+i)%16]+0x5a827999, md4Shift2[j])
				a, b, c, d = d, a, b, c
			}
		}
		for i := 0; i < 16; i++ {
			a = rol32(a+md4H(b, c, d)+x[md4Round3[i]]+0x6ed9eba1, md4Shift3[i%4])
			a, b, c, d = d, a, b, c
		}
		h[0] += a
		h[1] += b
		h[2] += c
		h[3] += d
	}
	out := make([]byte, 16)
	binary.LittleEndian.PutUint32(out[0:4], h[0])
	binary.LittleEndian.PutUint32(out[4:8], h[1])
	binary.LittleEndian.PutUint32(out[8:12], h[2])
	binary.LittleEndian.PutUint32(out[12:16], h[3])
	return out
}

func UTF16LE(s string) []byte {
	units := utf16.Encode([]rune(s))
	out := make([]byte, 0, len(units)*2)
	for _, u := range units {
		out = append(out, byte(u), byte(u>>8))
	}
	return out
}

func NTHash(password string) []byte {
	return MD4(UTF16LE(password))
}
