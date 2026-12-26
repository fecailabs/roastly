package kdc

import (
	"bytes"
	"net"
	"strings"
	"testing"
	"time"
)

func TestFrameRoundTrip(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	msg := bytes.Repeat([]byte{0xab}, 300)
	errCh := make(chan error, 1)
	go func() {
		errCh <- WriteFrame(server, msg)
	}()
	got, err := ReadFrame(client)
	if err != nil {
		t.Fatalf("ReadFrame: %v", err)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("WriteFrame: %v", err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("frame round trip mismatch: %d bytes vs %d", len(got), len(msg))
	}
}

func TestFrameSizeGuards(t *testing.T) {
	if err := WriteFrame(&bytes.Buffer{}, nil); err != ErrFrameSize {
		t.Errorf("empty WriteFrame err = %v", err)
	}
	if err := WriteFrame(&bytes.Buffer{}, make([]byte, MaxFrame+1)); err != ErrFrameSize {
		t.Errorf("oversize WriteFrame err = %v", err)
	}
	oversize := []byte{0x00, 0x10, 0x00, 0x01}
	if _, err := ReadFrame(bytes.NewReader(oversize)); err != ErrFrameSize {
		t.Errorf("oversize ReadFrame err = %v", err)
	}
	zero := []byte{0x00, 0x00, 0x00, 0x00}
	if _, err := ReadFrame(bytes.NewReader(zero)); err != ErrFrameSize {
		t.Errorf("zero ReadFrame err = %v", err)
	}
	if _, err := ReadFrame(bytes.NewReader([]byte{0x00})); err == nil {
		t.Error("truncated header should fail")
	}
}

func TestExchangeTCP(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	canned := []byte{0x7e, 0x01, 0x00, 0x30, 0x82, 0x01, 0x11}
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		msg, err := ReadFrame(conn)
		if err != nil {
			return
		}
		if !bytes.HasPrefix(msg, []byte{0x6a}) {
			return
		}
		_ = WriteFrame(conn, canned)
	}()
	host, port := listenerAddr(ln)
	got, err := ExchangeTCP(host, port, 2*time.Second, []byte{0x6a, 0x03, 0x02, 0x01, 0x05})
	if err != nil {
		t.Fatalf("ExchangeTCP: %v", err)
	}
	if !bytes.Equal(got, canned) {
		t.Errorf("reply = %x want %x", got, canned)
	}
}

func TestExchangeUDP(t *testing.T) {
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer conn.Close()
	canned := []byte{0x7e, 0x01, 0x00, 0x30, 0x01, 0x19, 0x06}
	go func() {
		buf := make([]byte, 2048)
		n, addr, err := conn.ReadFrom(buf)
		if err != nil {
			return
		}
		if !bytes.HasPrefix(buf[:n], []byte{0x6a}) {
			return
		}
		_, _ = conn.WriteTo(canned, addr)
	}()
	udpAddr := conn.LocalAddr().(*net.UDPAddr)
	got, err := ExchangeUDP("127.0.0.1", udpAddr.Port, 2*time.Second, []byte{0x6a, 0x03, 0x02, 0x01, 0x05})
	if err != nil {
		t.Fatalf("ExchangeUDP: %v", err)
	}
	if !bytes.Equal(got, canned) {
		t.Errorf("reply = %x want %x", got, canned)
	}
}

func TestAutoModeFallsBackToTCP(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	canned := []byte{0x7e, 0x02, 0x00, 0x30, 0x02}
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		if _, err := ReadFrame(conn); err != nil {
			return
		}
		_ = WriteFrame(conn, canned)
	}()
	host, port := listenerAddr(ln)
	got, err := Options{Host: host, Port: port, Timeout: 400 * time.Millisecond, Mode: "auto"}.Exchange([]byte{0x6a, 0x03, 0x02, 0x01, 0x05})
	if err != nil {
		t.Fatalf("auto exchange: %v", err)
	}
	if !bytes.Equal(got, canned) {
		t.Errorf("reply = %x want %x", got, canned)
	}
}

func TestTimeoutNoReply(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		if _, err := ReadFrame(conn); err != nil {
			return
		}
		time.Sleep(2 * time.Second)
	}()
	host, port := listenerAddr(ln)
	start := time.Now()
	_, err = ExchangeTCP(host, port, 200*time.Millisecond, []byte{0x6a, 0x03})
	if err == nil {
		t.Fatal("expected timeout error")
	}
	if !strings.Contains(err.Error(), "timed out") {
		t.Errorf("error = %v, want timeout wording", err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Errorf("timeout took %v", elapsed)
	}
}

func TestSplitHostPort(t *testing.T) {
	cases := []struct {
		in   string
		host string
		port int
		ok   bool
	}{
		{"dc01.corp.local", "dc01.corp.local", 88, true},
		{"127.0.0.1:1088", "127.0.0.1", 1088, true},
		{"127.0.0.1:0", "", 0, false},
		{"127.0.0.1:bad", "", 0, false},
		{"", "", 0, false},
	}
	for _, c := range cases {
		host, port, err := SplitHostPort(c.in)
		if c.ok && (err != nil || host != c.host || port != c.port) {
			t.Errorf("SplitHostPort(%q) = %q,%d,%v", c.in, host, port, err)
		}
		if !c.ok && err == nil {
			t.Errorf("SplitHostPort(%q) should fail", c.in)
		}
	}
}

func listenerAddr(ln net.Listener) (string, int) {
	addr := ln.Addr().(*net.TCPAddr)
	return addr.IP.String(), addr.Port
}
