package asn1

import (
	"bytes"
	"errors"
	"fmt"
	"time"
)

const (
	ClassUniversal   = 0
	ClassApplication = 1
	ClassContext     = 2
)

const (
	TagBool            = 0x01
	TagInt             = 0x02
	TagBitString       = 0x03
	TagOctetString     = 0x04
	TagNull            = 0x05
	TagEnum            = 0x0a
	TagUTF8            = 0x0c
	TagSequence        = 0x10
	TagPrintable       = 0x13
	TagIA5             = 0x16
	TagGeneralizedTime = 0x18
	TagGeneralString   = 0x1b
)

var (
	ErrTruncated   = errors.New("asn1: truncated or malformed data")
	ErrIndefinite  = errors.New("asn1: indefinite lengths are not supported")
	ErrHighTag     = errors.New("asn1: high tag numbers are not supported")
	ErrBadInteger  = errors.New("asn1: integer content is out of range")
	ErrNotTime     = errors.New("asn1: element is not a GeneralizedTime")
	ErrNotString   = errors.New("asn1: element is not a string type")
	ErrNotSequence = errors.New("asn1: element is not constructed")
)

const timeLayout = "20060102150405"

func encodeLength(n int) []byte {
	if n < 0x80 {
		return []byte{byte(n)}
	}
	var raw []byte
	for v := n; v > 0; v >>= 8 {
		raw = append([]byte{byte(v)}, raw...)
	}
	return append([]byte{byte(0x80 | len(raw))}, raw...)
}

func TLV(tag byte, content []byte) []byte {
	out := make([]byte, 0, len(content)+8)
	out = append(out, tag)
	out = append(out, encodeLength(len(content))...)
	out = append(out, content...)
	return out
}

func intContent(v int64) []byte {
	if v == 0 {
		return []byte{0x00}
	}
	neg := v < 0
	u := uint64(v)
	var raw [8]byte
	for i := 7; i >= 0; i-- {
		raw[i] = byte(u)
		u >>= 8
	}
	start := 0
	if neg {
		for start < 7 && raw[start] == 0xff && raw[start+1]&0x80 == 0x80 {
			start++
		}
	} else {
		for start < 7 && raw[start] == 0x00 && raw[start+1]&0x80 == 0x00 {
			start++
		}
	}
	return raw[start:]
}

func Int(v int64) []byte {
	return TLV(TagInt, intContent(v))
}

func Bool(v bool) []byte {
	b := byte(0x00)
	if v {
		b = 0xff
	}
	return TLV(TagBool, []byte{b})
}

func BitString(unused byte, bits []byte) []byte {
	content := make([]byte, 0, len(bits)+1)
	content = append(content, unused)
	content = append(content, bits...)
	return TLV(TagBitString, content)
}

func OctetString(b []byte) []byte {
	return TLV(TagOctetString, b)
}

func String(tag byte, s string) []byte {
	return TLV(tag, []byte(s))
}

func Null() []byte {
	return TLV(TagNull, nil)
}

func Sequence(children ...[]byte) []byte {
	return TLV(0x30, bytes.Join(children, nil))
}

func Application(tag byte, content []byte) []byte {
	return TLV(byte(ClassApplication)<<6|0x20|tag, content)
}

func Context(tag byte, content []byte) []byte {
	return TLV(byte(ClassContext)<<6|0x20|tag, content)
}

func CtxInt(tag byte, v int64) []byte {
	return Context(tag, Int(v))
}

func CtxEnum(tag byte, v int64) []byte {
	return Context(tag, TLV(TagEnum, intContent(v)))
}

func CtxOctet(tag byte, b []byte) []byte {
	return Context(tag, OctetString(b))
}

func CtxString(tag byte, s string) []byte {
	return Context(tag, String(TagGeneralString, s))
}

func CtxTime(tag byte, t time.Time) []byte {
	return Context(tag, TLV(TagGeneralizedTime, []byte(FormatTime(t))))
}

func CtxSequence(tag byte, children ...[]byte) []byte {
	return Context(tag, Sequence(children...))
}

func CtxBitString(tag byte, unused byte, bits []byte) []byte {
	return Context(tag, BitString(unused, bits))
}

func CtxPrincipalName(tag byte, nameType int, parts []string) []byte {
	return Context(tag, PrincipalName(nameType, parts))
}

func PrincipalName(nameType int, parts []string) []byte {
	strs := make([][]byte, 0, len(parts))
	for _, p := range parts {
		strs = append(strs, String(TagGeneralString, p))
	}
	return Sequence(CtxInt(0, int64(nameType)), CtxSequence(1, strs...))
}

func FormatTime(t time.Time) string {
	return t.UTC().Format(timeLayout) + "Z"
}

func ParseTime(s string) (time.Time, error) {
	if len(s) != 15 || s[14] != 'Z' {
		return time.Time{}, fmt.Errorf("asn1: kerberos time %q is not RFC 4120 GeneralizedTime", s)
	}
	return time.ParseInLocation(timeLayout, s[:14], time.UTC)
}

type Element struct {
	Class       byte
	Tag         byte
	Constructed bool
	Content     []byte
}

func Parse(data []byte) (Element, []byte, error) {
	if len(data) < 2 {
		return Element{}, nil, ErrTruncated
	}
	id := data[0]
	if id&0x1f == 0x1f {
		return Element{}, nil, ErrHighTag
	}
	length := int(data[1])
	offset := 2
	if length&0x80 != 0 {
		if length == 0x80 {
			return Element{}, nil, ErrIndefinite
		}
		count := length & 0x7f
		if count > 8 || offset+count > len(data) {
			return Element{}, nil, ErrTruncated
		}
		length = 0
		for i := 0; i < count; i++ {
			length = length<<8 | int(data[offset+i])
		}
		offset += count
	}
	if offset+length > len(data) {
		return Element{}, nil, ErrTruncated
	}
	el := Element{
		Class:       id >> 6,
		Tag:         id & 0x1f,
		Constructed: id&0x20 != 0,
		Content:     data[offset : offset+length],
	}
	return el, data[offset+length:], nil
}

func ParseAll(data []byte) ([]Element, error) {
	var out []Element
	for len(data) > 0 {
		el, rest, err := Parse(data)
		if err != nil {
			return nil, err
		}
		out = append(out, el)
		data = rest
	}
	return out, nil
}

func (e Element) Int() (int64, error) {
	el := e
	if e.Class != ClassUniversal || e.Tag != TagInt {
		inner, err := e.Inner()
		if err != nil {
			return 0, ErrBadInteger
		}
		el = inner
	}
	if el.Class != ClassUniversal || el.Tag != TagInt {
		return 0, ErrBadInteger
	}
	if len(el.Content) == 0 || len(el.Content) > 8 {
		return 0, ErrBadInteger
	}
	neg := el.Content[0]&0x80 != 0
	var v int64
	if neg {
		v = -1
	}
	for _, b := range el.Content {
		v = v<<8 | int64(b)
	}
	return v, nil
}

func (e Element) String() (string, error) {
	if e.Class != ClassUniversal {
		inner, err := e.Inner()
		if err != nil {
			return "", ErrNotString
		}
		return inner.String()
	}
	switch e.Tag {
	case TagGeneralString, TagUTF8, TagIA5, TagPrintable:
		return string(e.Content), nil
	}
	return "", ErrNotString
}

func (e Element) Time() (time.Time, error) {
	if e.Class != ClassUniversal || e.Tag != TagGeneralizedTime {
		inner, err := e.Inner()
		if err != nil {
			return time.Time{}, ErrNotTime
		}
		return inner.Time()
	}
	return ParseTime(string(e.Content))
}

func (e Element) Children() ([]Element, error) {
	if !e.Constructed {
		return nil, ErrNotSequence
	}
	return ParseAll(e.Content)
}

func (e Element) Find(tag byte) (Element, bool) {
	kids, err := e.Children()
	if err != nil {
		return Element{}, false
	}
	for _, k := range kids {
		if k.Class == ClassContext && k.Tag == tag {
			return k, true
		}
	}
	return Element{}, false
}

func (e Element) Inner() (Element, error) {
	el, rest, err := Parse(e.Content)
	if err != nil {
		return Element{}, err
	}
	if len(rest) != 0 {
		return Element{}, ErrTruncated
	}
	return el, nil
}
