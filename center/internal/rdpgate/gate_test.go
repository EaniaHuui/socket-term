package rdpgate_test

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"io"
	"net"
	"os"
	"testing"
	"time"

	"github.com/EaniaHuui/socket-term/center/internal/rdpgate"
)

func startFakeRDPServer(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	x224Confirm := []byte{
		0x03, 0x00, 0x00, 0x13,
		0x0e, 0xd0, 0x00, 0x00, 0x12, 0x34, 0x00,
		0x02, 0x00, 0x08, 0x00, 0x02, 0x00, 0x00, 0x00,
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 4096)
				first := true
				for {
					n, err := c.Read(buf)
					if n > 0 {
						if first && bytes.HasPrefix(buf[:n], []byte{0x03, 0x00}) {
							first = false
							_, _ = c.Write(x224Confirm)
						} else {
							_, _ = c.Write(buf[:n])
						}
					}
					if err != nil {
						return
					}
				}
			}(c)
		}
	}()
	return ln
}

func TestParsePortRange(t *testing.T) {
	lo, hi, err := rdpgate.ParsePortRange("33890-33899")
	if err != nil || lo != 33890 || hi != 33899 {
		t.Fatalf("got (%d,%d,%v)", lo, hi, err)
	}
	lo, hi, err = rdpgate.ParsePortRange("33890")
	if err != nil || lo != 33890 || hi != 33890 {
		t.Fatalf("single port got (%d,%d,%v)", lo, hi, err)
	}
	if _, _, err := rdpgate.ParsePortRange("70000-70001"); err == nil {
		t.Fatal("expected error for invalid port")
	}
}

func TestGateRelayAndIPAllowlist(t *testing.T) {
	rdpLn := startFakeRDPServer(t)
	mgr := rdpgate.NewManager(rdpgate.Config{
		BindAddr:       "127.0.0.1",
		AllowEphemeral: true,
	})
	defer mgr.CloseAll()

	dial := func(port int) (net.Conn, error) {
		return net.Dial("tcp", rdpLn.Addr().String())
	}

	// Open restricted to a non-matching IP: loopback client must be rejected.
	info, err := mgr.Open(rdpgate.OpenRequest{
		OwnerUserID: 1,
		HostID:      6,
		HostName:    "ubuntu",
		TargetPort:  3389,
		TTL:         10 * time.Minute,
		AllowedIP:   "203.0.113.10",
		Dial:        dial,
	})
	if err != nil {
		t.Fatalf("open gate: %v", err)
	}

	c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", itoa(info.ListenPort)), 2*time.Second)
	if err != nil {
		t.Fatalf("dial rejected test: %v", err)
	}
	_ = c.SetDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 16)
	if n, err := c.Read(buf); err == nil || n > 0 {
		t.Fatalf("expected immediate close for non-allowed IP, got n=%d err=%v", n, err)
	}
	_ = c.Close()

	// Refresh same host+targetPort with AllowedIP=127.0.0.1: must reuse same port!
	info2, err := mgr.Open(rdpgate.OpenRequest{
		OwnerUserID: 1,
		HostID:      6,
		HostName:    "ubuntu",
		TargetPort:  3389,
		TTL:         10 * time.Minute,
		AllowedIP:   "127.0.0.1",
		Dial:        dial,
	})
	if err != nil {
		t.Fatalf("refresh gate: %v", err)
	}
	if info2.ID != info.ID || info2.ListenPort != info.ListenPort {
		t.Fatalf("expected port reuse, got old=%+v new=%+v", info, info2)
	}

	// Now RDP handshake succeeds.
	c2, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", itoa(info2.ListenPort)), 2*time.Second)
	if err != nil {
		t.Fatalf("dial allowed: %v", err)
	}
	defer c2.Close()
	_ = c2.SetDeadline(time.Now().Add(2 * time.Second))
	x224Req := []byte{
		0x03, 0x00, 0x00, 0x13,
		0x0e, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x01, 0x00, 0x08, 0x00, 0x03, 0x00, 0x00, 0x00,
	}
	if _, err := c2.Write(x224Req); err != nil {
		t.Fatal(err)
	}
	resp := make([]byte, 19)
	if _, err := io.ReadFull(c2, resp); err != nil {
		t.Fatalf("read x224 confirm: %v", err)
	}
	if resp[0] != 0x03 || resp[5] != 0xd0 {
		t.Fatalf("unexpected x224 confirm: %x", resp)
	}

	// Closing the gate closes the listener and active connection.
	if err := mgr.Close(1, info2.ID); err != nil {
		t.Fatalf("close gate: %v", err)
	}
	if len(mgr.ListForOwner(1)) != 0 {
		t.Fatal("expected 0 active sessions after Close")
	}
}

// TestLiveLocalGNOMERDPGate is an opt-in smoke test (SOCKET_TERM_TEST_LOCAL_RDP=1)
// verifying a real X.224 + TLS handshake against local gnome-remote-desktop :3389.
func TestLiveLocalGNOMERDPGate(t *testing.T) {
	if os.Getenv("SOCKET_TERM_TEST_LOCAL_RDP") != "1" {
		t.Skip("set SOCKET_TERM_TEST_LOCAL_RDP=1 to test against local 127.0.0.1:3389")
	}
	mgr := rdpgate.NewManager(rdpgate.Config{
		BindAddr:       "127.0.0.1",
		AllowEphemeral: true,
	})
	defer mgr.CloseAll()

	info, err := mgr.Open(rdpgate.OpenRequest{
		OwnerUserID: 1,
		HostID:      6,
		HostName:    "local-ubuntu",
		TargetPort:  3389,
		TTL:         5 * time.Minute,
		AllowedIP:   "127.0.0.1",
		Dial: func(port int) (net.Conn, error) {
			return net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", itoa(port)), 3*time.Second)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", itoa(info.ListenPort)), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))

	x224Req := []byte{
		0x03, 0x00, 0x00, 0x13,
		0x0e, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x01, 0x00, 0x08, 0x00, 0x03, 0x00, 0x00, 0x00,
	}
	if _, err := c.Write(x224Req); err != nil {
		t.Fatal(err)
	}
	hdr := make([]byte, 4)
	if _, err := io.ReadFull(c, hdr); err != nil {
		t.Fatal(err)
	}
	pktLen := int(hdr[2])<<8 | int(hdr[3])
	body := make([]byte, pktLen-4)
	if _, err := io.ReadFull(c, body); err != nil {
		t.Fatal(err)
	}
	if hdr[0] != 0x03 || body[1] != 0xd0 {
		t.Fatalf("unexpected X.224 response: %x %x", hdr, body)
	}

	tlsConn := tls.Client(c, &tls.Config{InsecureSkipVerify: true})
	if err := tlsConn.Handshake(); err != nil {
		t.Fatalf("RDP TLS handshake failed: %v", err)
	}
	fp := sha256.Sum256(tlsConn.ConnectionState().PeerCertificates[0].Raw)
	t.Logf("verified real GNOME Remote Desktop TLS via rdpgate: subject=%q sha256=%x",
		tlsConn.ConnectionState().PeerCertificates[0].Subject.CommonName, fp[:8])
}

func itoa(n int) string {
	return net.JoinHostPort("", string(rune(0)))[0:0] + func(v int) string {
		// avoid importing strconv twice
		if v == 0 {
			return "0"
		}
		var d [20]byte
		i := len(d)
		for v > 0 {
			i--
			d[i] = byte('0' + v%10)
			v /= 10
		}
		return string(d[i:])
	}(n)
}
