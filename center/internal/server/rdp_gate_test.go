package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/EaniaHuui/socket-term/center/internal/rdpgate"
	"github.com/EaniaHuui/socket-term/center/internal/store"
	"github.com/EaniaHuui/socket-term/center/internal/terminal"
	"github.com/EaniaHuui/socket-term/center/internal/vault"
)

type fakeRDPDialer struct {
	ln       net.Listener
	lastPort int
	called   int
}

func (f *fakeRDPDialer) Dial(h store.Host, sec terminal.Secret, port int) (net.Conn, error) {
	f.called++
	f.lastPort = port
	return net.Dial("tcp", f.ln.Addr().String())
}

func serveFakeRDP(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	confirm := []byte{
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
				n, err := c.Read(buf)
				if err != nil || n == 0 {
					return
				}
				if bytes.HasPrefix(buf[:n], []byte{0x03, 0x00}) {
					_, _ = c.Write(confirm)
				}
			}(c)
		}
	}()
	return ln
}

func newRDPTestServer(t *testing.T, dialer TunnelDialer) (*Server, string, int64) {
	t.Helper()
	st, err := store.Open(t.TempDir() + "/rdp-api.db")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	v, err := vault.New("rdp-test-master-key")
	if err != nil {
		t.Fatal(err)
	}
	srv := New(st, v, nil, 0)
	srv.TunnelDialer = dialer
	srv.RDPGate = rdpgate.NewManager(rdpgate.Config{
		BindAddr:       "127.0.0.1",
		AllowEphemeral: true,
	})
	t.Cleanup(srv.RDPGate.CloseAll)

	if err := srv.BootstrapAdmin(context.Background(), "admin", "secret-pass"); err != nil {
		t.Fatal(err)
	}
	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(`{"username":"admin","password":"secret-pass"}`))
	srv.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("login %d: %s", rr.Code, rr.Body.String())
	}
	var loginResp struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &loginResp)

	blob, err := v.Seal([]byte(`{"password":"ssh-pw"}`))
	if err != nil {
		t.Fatal(err)
	}
	h, err := st.CreateHost(context.Background(), store.HostCreate{
		OwnerUserID: 1, Name: "ubuntu-desktop", Address: "127.0.0.1", Port: 22,
		SSHUsername: "ubuntu", HasPassword: true, SecretBlob: blob,
	})
	if err != nil {
		t.Fatal(err)
	}
	return srv, loginResp.Token, h.ID
}

func TestRDPGateAPILifecycle(t *testing.T) {
	rdpLn := serveFakeRDP(t)
	fd := &fakeRDPDialer{ln: rdpLn}
	srv, token, hostID := newRDPTestServer(t, fd)

	// 1. Unauthorized rejected.
	rr := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/api/v1/rdp", nil))
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("want 401, got %d", rr.Code)
	}

	// 2. Open gate via POST /api/v1/rdp with X-Real-IP=127.0.0.1 behind loopback proxy.
	body := `{"host_id":` + strconv.FormatInt(hostID, 10) + `,"target_port":3389,"ttl_minutes":30,"restrict_ip":true}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/rdp", strings.NewReader(body))
	req.Host = "203.0.113.10:8443"
	req.RemoteAddr = "127.0.0.1:54321"
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("X-Real-IP", "127.0.0.1")
	rr = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("open rdp %d: %s", rr.Code, rr.Body.String())
	}

	var openResp struct {
		PublicHost string        `json:"public_host"`
		ClientIP   string        `json:"client_ip"`
		Session    rdpSessionDTO `json:"session"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &openResp); err != nil {
		t.Fatal(err)
	}
	if openResp.PublicHost != "203.0.113.10" {
		t.Fatalf("want public_host 203.0.113.10, got %q", openResp.PublicHost)
	}
	if openResp.Session.AllowedIP != "127.0.0.1" {
		t.Fatalf("want allowed_ip 127.0.0.1, got %q", openResp.Session.AllowedIP)
	}
	if !strings.HasPrefix(openResp.Session.PublicAddress, "203.0.113.10:") {
		t.Fatalf("unexpected public_address %q", openResp.Session.PublicAddress)
	}

	// 3. Connect as a native RDP client directly to the opened TCP port.
	c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(openResp.Session.ListenPort)), 2*time.Second)
	if err != nil {
		t.Fatalf("dial opened rdp port: %v", err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	x224Req := []byte{
		0x03, 0x00, 0x00, 0x13,
		0x0e, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x01, 0x00, 0x08, 0x00, 0x03, 0x00, 0x00, 0x00,
	}
	if _, err := c.Write(x224Req); err != nil {
		t.Fatal(err)
	}
	confirm := make([]byte, 19)
	if _, err := io.ReadFull(c, confirm); err != nil {
		t.Fatalf("read x224 confirm: %v", err)
	}
	if confirm[0] != 0x03 || confirm[5] != 0xd0 || fd.lastPort != 3389 {
		t.Fatalf("unexpected confirm %x port=%d", confirm, fd.lastPort)
	}

	// 4. Close via DELETE /api/v1/rdp/{id}.
	delReq := httptest.NewRequest(http.MethodDelete, "/api/v1/rdp/"+openResp.Session.ID, nil)
	delReq.Header.Set("Authorization", "Bearer "+token)
	rr = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, delReq)
	if rr.Code != http.StatusNoContent {
		t.Fatalf("want 204, got %d: %s", rr.Code, rr.Body.String())
	}

	// 5. List is now empty.
	listReq := httptest.NewRequest(http.MethodGet, "/api/v1/rdp", nil)
	listReq.Header.Set("Authorization", "Bearer "+token)
	rr = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, listReq)
	var listResp struct {
		Sessions []rdpSessionDTO `json:"sessions"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &listResp)
	if len(listResp.Sessions) != 0 {
		t.Fatalf("expected 0 sessions after delete, got %d", len(listResp.Sessions))
	}

	// 6. Open permanent gate (default when ttl_minutes=0) and verify restore after restart.
	permBody := `{"host_id":` + strconv.FormatInt(hostID, 10) + `,"target_port":3389}`
	permReq := httptest.NewRequest(http.MethodPost, "/api/v1/rdp", strings.NewReader(permBody))
	permReq.Host = "203.0.113.10:8443"
	permReq.Header.Set("Authorization", "Bearer "+token)
	rr = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, permReq)
	if rr.Code != http.StatusOK {
		t.Fatalf("open permanent rdp %d: %s", rr.Code, rr.Body.String())
	}
	var permResp struct {
		Session rdpSessionDTO `json:"session"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &permResp)
	if !permResp.Session.Permanent || permResp.Session.ExpiresAt != "" || permResp.Session.AllowedIP != "" {
		t.Fatalf("expected permanent open gate without expiry/IP lock, got %+v", permResp.Session)
	}
	savedPort := permResp.Session.ListenPort

	// Simulate Center restart: close old manager, attach fresh manager, call RestoreRDPGates.
	srv.RDPGate.CloseAll()
	srv.RDPGate = rdpgate.NewManager(rdpgate.Config{
		BindAddr:       "127.0.0.1",
		AllowEphemeral: true,
	})
	t.Cleanup(srv.RDPGate.CloseAll)
	if err := srv.RestoreRDPGates(context.Background()); err != nil {
		t.Fatalf("RestoreRDPGates: %v", err)
	}
	restored := srv.RDPGate.ListForOwner(1)
	if len(restored) != 1 || restored[0].ListenPort != savedPort || !restored[0].Permanent {
		t.Fatalf("expected restored permanent port %d, got %+v", savedPort, restored)
	}
}
