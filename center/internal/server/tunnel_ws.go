package server

import (
	"errors"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"

	"github.com/EaniaHuui/socket-term/center/internal/store"
	"github.com/EaniaHuui/socket-term/center/internal/terminal"
	"golang.org/x/net/websocket"
)

// TunnelDialer is the seam between the WebSocket tunnel handler and the SSH
// dial machinery. Production uses sshTunnelDialer; tests inject a fake.
type TunnelDialer interface {
	// Dial connects to the given host over SSH and forwards a TCP channel to
	// 127.0.0.1:port on that host. The target is pinned to the SSH host loopback
	// so the tunnel cannot be repointed at arbitrary LAN addresses.
	Dial(h store.Host, sec terminal.Secret, port int) (net.Conn, error)
}

type sshTunnelDialer struct{}

func (sshTunnelDialer) Dial(h store.Host, sec terminal.Secret, port int) (net.Conn, error) {
	return terminal.DialTCPTunnel(terminal.DialInfo{
		Address:  h.Address,
		Port:     h.Port,
		Username: h.SSHUsername,
		Secret:   sec,
	}, net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
}

// handleTunnelWS proxies raw binary WebSocket frames to a TCP channel opened
// over SSH on the target host (wire: RFB/VNC). Unlike the terminal endpoint,
// frames are binary and the PSK content-encryption wrapper does not apply:
// transport confidentiality comes from TLS terminated at the reverse proxy.
func (s *Server) handleTunnelWS(ws *websocket.Conn) {
	defer ws.Close()
	r := ws.Request()
	token := r.URL.Query().Get("token")
	if token == "" {
		h := r.Header.Get("Authorization")
		if strings.HasPrefix(h, "Bearer ") {
			token = strings.TrimSpace(strings.TrimPrefix(h, "Bearer "))
		}
	}
	if token == "" {
		log.Printf("tunnel rejected: missing token")
		return
	}
	u, err := s.Store.FindSessionUser(r.Context(), token, s.Now().UTC())
	if err != nil {
		log.Printf("tunnel rejected: unauthorized")
		return
	}
	hostID, err := strconv.ParseInt(r.URL.Query().Get("host_id"), 10, 64)
	if err != nil || hostID <= 0 {
		log.Printf("tunnel rejected: bad host_id by=%s", u.Username)
		return
	}
	port, err := strconv.Atoi(r.URL.Query().Get("port"))
	if err != nil || port < 1 || port > 65535 {
		log.Printf("tunnel rejected: bad port by=%s host_id=%d", u.Username, hostID)
		return
	}
	h, err := s.Store.GetHostForOwner(r.Context(), hostID, u.ID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			log.Printf("tunnel rejected: host not found host_id=%d by=%s", hostID, u.Username)
		} else {
			log.Printf("tunnel host lookup failed host_id=%d by=%s: %v", hostID, u.Username, err)
		}
		return
	}
	if s.Vault == nil {
		log.Printf("tunnel rejected: vault not configured")
		return
	}
	raw, err := s.Vault.Open(h.SecretBlob)
	if err != nil {
		log.Printf("tunnel rejected: decrypt credentials failed host_id=%d", hostID)
		return
	}
	sec, err := terminal.ParseSecretJSON(raw)
	if err != nil {
		log.Printf("tunnel rejected: bad credentials payload host_id=%d", hostID)
		return
	}
	dialer := s.TunnelDialer
	if dialer == nil {
		dialer = sshTunnelDialer{}
	}
	conn, err := dialer.Dial(h, sec, port)
	if err != nil {
		log.Printf("tunnel dial failed host_id=%d port=%d by=%s: %v", hostID, port, u.Username, err)
		return
	}
	defer conn.Close()
	log.Printf("tunnel opened host_id=%d port=%d by=%s content_enc=binary/tls-only",
		hostID, port, u.Username)

	// TCP -> WS. Single writer goroutine; x/net/websocket serializes sends
	// internally, so one writer is safe.
	go func() {
		buf := make([]byte, 32*1024)
		for {
			n, err := conn.Read(buf)
			if n > 0 {
				if err := websocket.Message.Send(ws, buf[:n]); err != nil {
					conn.Close()
					return
				}
			}
			if err != nil {
				ws.Close()
				return
			}
		}
	}()

	// WS -> TCP. This goroutine is the sole WS reader.
	for {
		var data []byte
		if err := websocket.Message.Receive(ws, &data); err != nil {
			conn.Close()
			return
		}
		if _, err := conn.Write(data); err != nil {
			ws.Close()
			return
		}
	}
}

func (s *Server) tunnelWSHandler() http.Handler {
	return websocket.Server{
		Handshake: func(cfg *websocket.Config, r *http.Request) error {
			return nil
		},
		Handler: s.handleTunnelWS,
	}
}
