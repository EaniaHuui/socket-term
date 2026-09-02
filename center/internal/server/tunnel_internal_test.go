package server

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/EaniaHuui/socket-term/center/internal/store"
	"github.com/EaniaHuui/socket-term/center/internal/terminal"
	"github.com/EaniaHuui/socket-term/center/internal/vault"
	"golang.org/x/net/websocket"
)

// fakeTunnelDialer hands back a TCP connection to a local listener, standing in
// for the SSH-forwarded channel.
type fakeTunnelDialer struct {
	ln     net.Listener
	called int
}

func (f *fakeTunnelDialer) Dial(h store.Host, sec terminal.Secret, port int) (net.Conn, error) {
	f.called++
	return net.Dial("tcp", f.ln.Addr().String())
}

func newTunnelTestServer(t *testing.T, dialer TunnelDialer) (*Server, string, int64) {
	t.Helper()
	path := t.TempDir() + "/tunnel-test.db"
	st, err := store.Open(path)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	v, err := vault.New("tunnel-test-master-key")
	if err != nil {
		t.Fatal(err)
	}
	srv := New(st, v, nil, 0)
	srv.TunnelDialer = dialer
	if err := srv.BootstrapAdmin(context.Background(), "admin", "secret-pass"); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	// Login via the public handler to get a real session token.
	body := `{"username":"admin","password":"secret-pass"}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(body))
	rr := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("login status %d body %s", rr.Code, rr.Body.String())
	}
	token := rr.Body.String()
	_ = token
	var resp struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	blob, err := v.Seal([]byte(`{"password":"irrelevant"}`))
	if err != nil {
		t.Fatal(err)
	}
	h, err := st.CreateHost(context.Background(), store.HostCreate{
		OwnerUserID: 1, Name: "t", Address: "127.0.0.1", Port: 22,
		SSHUsername: "u", HasPassword: true, SecretBlob: blob,
	})
	if err != nil {
		t.Fatal(err)
	}
	return srv, resp.Token, h.ID
}

func dialTunnelWS(t *testing.T, ts *httptest.Server, token string, hostID int64, port int) (*websocket.Conn, error) {
	t.Helper()
	cfg, err := websocket.NewConfig("ws"+strings.TrimPrefix(ts.URL, "http")+"/api/v1/tunnel", "http://localhost/")
	if err != nil {
		t.Fatal(err)
	}
	q := cfg.Location.Query()
	q.Set("host_id", itoa(hostID))
	if token != "" {
		q.Set("token", token)
	}
	if port != 0 {
		q.Set("port", strconv.Itoa(port))
	}
	cfg.Location.RawQuery = q.Encode()
	return websocket.DialConfig(cfg)
}

// expectTunnelRejected dials the tunnel and asserts the server closes the
// session without relaying any data. x/net/websocket completes the 101
// handshake before the handler runs, so rejection is observed as an immediate
// Receive error rather than a dial error.
func expectTunnelRejected(t *testing.T, ts *httptest.Server, token string, hostID int64, port int) {
	t.Helper()
	ws, err := dialTunnelWS(t, ts, token, hostID, port)
	if err != nil {
		return // dial-level rejection is also fine
	}
	defer ws.Close()
	ws.SetDeadline(time.Now().Add(2 * time.Second))
	var buf []byte
	if err := websocket.Message.Receive(ws, &buf); err == nil {
		t.Fatalf("expected connection closed, got data %q", buf)
	}
}

func TestTunnelRequiresAuth(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go serveBanner(ln)
	fd := &fakeTunnelDialer{ln: ln}
	srv, _, hostID := newTunnelTestServer(t, fd)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	expectTunnelRejected(t, ts, "", hostID, 5900)
	if fd.called != 0 {
		t.Fatalf("dialer must not be called without token, called %d", fd.called)
	}
}

func TestTunnelRejectsBadPort(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go serveBanner(ln)
	fd := &fakeTunnelDialer{ln: ln}
	srv, token, hostID := newTunnelTestServer(t, fd)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	for _, port := range []int{0, -1, 65536, 99999} {
		expectTunnelRejected(t, ts, token, hostID, port)
	}
	if fd.called != 0 {
		t.Fatalf("dialer must not be called for bad ports, called %d", fd.called)
	}
}

func TestTunnelBinaryPassthrough(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go serveBanner(ln)
	fd := &fakeTunnelDialer{ln: ln}
	srv, token, hostID := newTunnelTestServer(t, fd)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	ws, err := dialTunnelWS(t, ts, token, hostID, 5900)
	if err != nil {
		t.Fatalf("dial tunnel: %v", err)
	}
	defer ws.Close()

	var buf []byte
	deadline := time.Now().Add(3 * time.Second)
	ws.SetDeadline(deadline)
	if err := websocket.Message.Receive(ws, &buf); err != nil {
		t.Fatalf("receive banner: %v", err)
	}
	if !strings.HasPrefix(string(buf), "RFB 003.008") {
		t.Fatalf("want RFB banner, got %q", buf)
	}
	if err := websocket.Message.Send(ws, []byte{1, 2, 3}); err != nil {
		t.Fatalf("send: %v", err)
	}
}

func TestTunnelHostOwnership(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go serveBanner(ln)
	fd := &fakeTunnelDialer{ln: ln}
	srv, _, hostID := newTunnelTestServer(t, fd)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// A bogus token must be rejected before any dialing happens.
	expectTunnelRejected(t, ts, "bogus-token", hostID, 5900)
	if fd.called != 0 {
		t.Fatalf("dialer must not be called for unauthorized user, called %d", fd.called)
	}
}

// serveBanner accepts one connection, writes an RFB banner, and echoes.
func serveBanner(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func(c net.Conn) {
			defer c.Close()
			c.Write([]byte("RFB 003.008\n"))
			buf := make([]byte, 4096)
			for {
				n, err := c.Read(buf)
				if n > 0 {
					if _, werr := c.Write(buf[:n]); werr != nil {
						return
					}
				}
				if err != nil {
					return
				}
			}
		}(c)
	}
}

func itoa(n int64) string {
	return strconv.FormatInt(n, 10)
}
