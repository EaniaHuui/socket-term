package server

import (
	"errors"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"sync"

	"github.com/EaniaHuui/socket-term/center/internal/store"
	"github.com/EaniaHuui/socket-term/center/internal/terminal"
	"golang.org/x/net/websocket"
)

// Wire protocol (JSON text frames):
//
//	client -> server: {"type":"input","data":"..."} | {"type":"resize","rows":40,"cols":120}
//	server -> client: {"type":"output","data":"..."} | {"type":"error","message":"..."} | {"type":"exit"}
type wsIn struct {
	Type string `json:"type"`
	Data string `json:"data"`
	Rows int    `json:"rows"`
	Cols int    `json:"cols"`
}

type wsOut struct {
	Type    string `json:"type"`
	Data    string `json:"data,omitempty"`
	Message string `json:"message,omitempty"`
}

func (s *Server) handleTerminalWS(ws *websocket.Conn) {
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
		_ = websocket.JSON.Send(ws, wsOut{Type: "error", Message: "missing token"})
		return
	}
	u, err := s.Store.FindSessionUser(r.Context(), token, s.Now().UTC())
	if err != nil {
		_ = websocket.JSON.Send(ws, wsOut{Type: "error", Message: "unauthorized"})
		return
	}
	hostID, err := strconv.ParseInt(r.URL.Query().Get("host_id"), 10, 64)
	if err != nil || hostID <= 0 {
		_ = websocket.JSON.Send(ws, wsOut{Type: "error", Message: "host_id required"})
		return
	}
	h, err := s.Store.GetHostForOwner(r.Context(), hostID, u.ID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			_ = websocket.JSON.Send(ws, wsOut{Type: "error", Message: "host not found"})
			return
		}
		_ = websocket.JSON.Send(ws, wsOut{Type: "error", Message: "internal error"})
		return
	}
	if s.Vault == nil {
		_ = websocket.JSON.Send(ws, wsOut{Type: "error", Message: "vault not configured"})
		return
	}
	raw, err := s.Vault.Open(h.SecretBlob)
	if err != nil {
		_ = websocket.JSON.Send(ws, wsOut{Type: "error", Message: "decrypt credentials failed"})
		return
	}
	sec, err := terminal.ParseSecretJSON(raw)
	if err != nil {
		_ = websocket.JSON.Send(ws, wsOut{Type: "error", Message: "bad credentials payload"})
		return
	}
	sess, err := terminal.Open(terminal.DialInfo{
		Address:  h.Address,
		Port:     h.Port,
		Username: h.SSHUsername,
		Secret:   sec,
	})
	if err != nil {
		log.Printf("terminal ssh open failed host_id=%d user=%s addr=%s@%s:%d: %v",
			hostID, u.Username, h.SSHUsername, h.Address, h.Port, err)
		_ = websocket.JSON.Send(ws, wsOut{Type: "error", Message: "ssh: " + err.Error()})
		return
	}
	log.Printf("terminal session opened host_id=%d by=%s -> %s@%s:%d",
		hostID, u.Username, h.SSHUsername, h.Address, h.Port)
	defer sess.Close()

	var writeMu sync.Mutex
	send := func(msg wsOut) {
		writeMu.Lock()
		defer writeMu.Unlock()
		_ = websocket.JSON.Send(ws, msg)
	}

	done := make(chan struct{})
	copyOut := func(rdr io.Reader) {
		buf := make([]byte, 32*1024)
		for {
			n, err := rdr.Read(buf)
			if n > 0 {
				send(wsOut{Type: "output", Data: string(buf[:n])})
			}
			if err != nil {
				return
			}
		}
	}
	go copyOut(sess.Stdout())
	go copyOut(sess.Stderr())
	go func() {
		_ = sess.Wait()
		close(done)
	}()

	inCh := make(chan wsIn, 8)
	errCh := make(chan error, 1)
	go func() {
		for {
			var msg wsIn
			if err := websocket.JSON.Receive(ws, &msg); err != nil {
				errCh <- err
				return
			}
			inCh <- msg
		}
	}()

	for {
		select {
		case <-done:
			send(wsOut{Type: "exit"})
			return
		case err := <-errCh:
			if err != nil {
				return
			}
		case msg := <-inCh:
			switch msg.Type {
			case "input":
				if _, err := sess.Stdin().Write([]byte(msg.Data)); err != nil {
					send(wsOut{Type: "error", Message: "write stdin failed"})
					return
				}
			case "resize":
				_ = sess.Resize(msg.Rows, msg.Cols)
			}
		}
	}
}

func (s *Server) terminalWSHandler() http.Handler {
	return websocket.Server{
		Handshake: func(cfg *websocket.Config, r *http.Request) error {
			return nil
		},
		Handler: s.handleTerminalWS,
	}
}
