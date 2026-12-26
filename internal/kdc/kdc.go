package kdc

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"time"
)

const (
	DefaultPort = 88
	MaxFrame    = 1 << 20
	udpMaxSmall = 1100
)

var (
	ErrFrameSize = errors.New("kdc: tcp frame size out of range")
	ErrTimeout   = errors.New("kdc: exchange timed out")
)

type Options struct {
	Host    string
	Port    int
	Timeout time.Duration
	Mode    string
}

func (o Options) port() int {
	if o.Port == 0 {
		return DefaultPort
	}
	return o.Port
}

func (o Options) timeout() time.Duration {
	if o.Timeout <= 0 {
		return 5 * time.Second
	}
	return o.Timeout
}

func (o Options) Exchange(msg []byte) ([]byte, error) {
	mode := o.Mode
	if mode == "" {
		mode = "auto"
	}
	if mode == "udp" || (mode == "auto" && len(msg) <= udpMaxSmall) {
		reply, err := ExchangeUDP(o.Host, o.port(), o.timeout(), msg)
		if err == nil {
			return reply, nil
		}
		if mode == "udp" {
			return nil, err
		}
	}
	return ExchangeTCP(o.Host, o.port(), o.timeout(), msg)
}

func Exchange(host string, port int, timeout time.Duration, msg []byte) ([]byte, error) {
	return Options{Host: host, Port: port, Timeout: timeout}.Exchange(msg)
}

func ExchangeTCP(host string, port int, timeout time.Duration, msg []byte) ([]byte, error) {
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		if isTimeout(err) {
			return nil, fmt.Errorf("kdc: tcp dial %s: %w", addr, ErrTimeout)
		}
		return nil, fmt.Errorf("kdc: tcp dial %s: %w", addr, err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return nil, fmt.Errorf("kdc: tcp deadline: %w", err)
	}
	if err := WriteFrame(conn, msg); err != nil {
		return nil, err
	}
	return ReadFrame(conn)
}

func ExchangeUDP(host string, port int, timeout time.Duration, msg []byte) ([]byte, error) {
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	conn, err := net.DialTimeout("udp", addr, timeout)
	if err != nil {
		return nil, fmt.Errorf("kdc: udp dial %s: %w", addr, err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return nil, fmt.Errorf("kdc: udp deadline: %w", err)
	}
	if _, err := conn.Write(msg); err != nil {
		return nil, fmt.Errorf("kdc: udp write %s: %w", addr, err)
	}
	buf := make([]byte, 65535)
	n, err := conn.Read(buf)
	if err != nil {
		if isTimeout(err) {
			return nil, fmt.Errorf("kdc: udp read %s: %w", addr, ErrTimeout)
		}
		return nil, fmt.Errorf("kdc: udp read %s: %w", addr, err)
	}
	out := make([]byte, n)
	copy(out, buf[:n])
	return out, nil
}

func isTimeout(err error) bool {
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

func WriteFrame(w io.Writer, msg []byte) error {
	if len(msg) == 0 || len(msg) > MaxFrame {
		return ErrFrameSize
	}
	head := make([]byte, 4, 4+len(msg))
	binary.BigEndian.PutUint32(head, uint32(len(msg)))
	head = append(head, msg...)
	if _, err := w.Write(head); err != nil {
		if isTimeout(err) {
			return fmt.Errorf("kdc: %w: tcp write", ErrTimeout)
		}
		return fmt.Errorf("kdc: tcp write: %w", err)
	}
	return nil
}

func ReadFrame(r io.Reader) ([]byte, error) {
	var head [4]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		if isTimeout(err) {
			return nil, fmt.Errorf("kdc: %w: read frame header", ErrTimeout)
		}
		return nil, fmt.Errorf("kdc: read frame header: %w", err)
	}
	n := binary.BigEndian.Uint32(head[:])
	if n == 0 || n > MaxFrame {
		return nil, ErrFrameSize
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		if isTimeout(err) {
			return nil, fmt.Errorf("kdc: %w: read frame body", ErrTimeout)
		}
		return nil, fmt.Errorf("kdc: read frame body: %w", err)
	}
	return buf, nil
}

func SplitHostPort(dc string) (string, int, error) {
	if dc == "" {
		return "", 0, fmt.Errorf("kdc: empty domain controller address")
	}
	if host, portStr, err := net.SplitHostPort(dc); err == nil {
		port, err := strconv.Atoi(portStr)
		if err != nil || port < 1 || port > 65535 {
			return "", 0, fmt.Errorf("kdc: bad port in address %q", dc)
		}
		return host, port, nil
	}
	return dc, DefaultPort, nil
}
