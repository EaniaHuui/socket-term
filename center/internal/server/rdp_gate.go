package server

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/EaniaHuui/socket-term/center/internal/rdpgate"
	"github.com/EaniaHuui/socket-term/center/internal/store"
	"github.com/EaniaHuui/socket-term/center/internal/terminal"
)

// TunnelDialer opens the SSH-forwarded TCP channel to 127.0.0.1:port on the
// target host. Production uses sshTunnelDialer; tests inject a fake.
type TunnelDialer interface {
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

type openRDPRequest struct {
	HostID     int64 `json:"host_id"`
	TargetPort int   `json:"target_port"`
	Permanent  *bool `json:"permanent"`   // nil defaults to true when ttl_minutes == 0
	TTLMinutes int   `json:"ttl_minutes"` // 0 = permanent
	RestrictIP *bool `json:"restrict_ip"` // nil defaults to false for permanent, true for temporary
}

type rdpSessionDTO struct {
	rdpgate.SessionInfo
	PublicAddress string `json:"public_address"`
}

// RestoreRDPGates re-opens all persisted always-on RDP forwards from SQLite on
// Center startup so native Windows App bookmarks keep working across restarts.
func (s *Server) RestoreRDPGates(ctx context.Context) error {
	if s.RDPGate == nil || !s.RDPGate.Enabled() || s.Store == nil || s.Vault == nil {
		return nil
	}
	rows, err := s.Store.ListAllRDPForwards(ctx)
	if err != nil {
		return err
	}
	dialer := s.TunnelDialer
	if dialer == nil {
		dialer = sshTunnelDialer{}
	}
	for _, f := range rows {
		h, err := s.Store.GetHostForOwner(ctx, f.HostID, f.OwnerUserID)
		if err != nil {
			log.Printf("rdpgate restore skip id=%s host_id=%d: %v", f.ID, f.HostID, err)
			continue
		}
		raw, err := s.Vault.Open(h.SecretBlob)
		if err != nil {
			log.Printf("rdpgate restore skip id=%s host_id=%d: decrypt failed: %v", f.ID, f.HostID, err)
			continue
		}
		sec, err := terminal.ParseSecretJSON(raw)
		if err != nil {
			log.Printf("rdpgate restore skip id=%s host_id=%d: bad secret: %v", f.ID, f.HostID, err)
			continue
		}
		hostSnap := h
		secSnap := sec
		info, err := s.RDPGate.Open(rdpgate.OpenRequest{
			ID:            f.ID,
			OwnerUserID:   f.OwnerUserID,
			HostID:        h.ID,
			HostName:      h.Name,
			PreferredPort: f.ListenPort,
			TargetPort:    f.TargetPort,
			Permanent:     true,
			AllowedIP:     f.AllowedIP,
			Dial: func(targetPort int) (net.Conn, error) {
				return dialer.Dial(hostSnap, secSnap, targetPort)
			},
		})
		if err != nil {
			log.Printf("rdpgate restore failed id=%s host_id=%d port=%d: %v", f.ID, f.HostID, f.ListenPort, err)
			continue
		}
		if info.ListenPort != f.ListenPort {
			f.ListenPort = info.ListenPort
			_ = s.Store.UpsertRDPForward(ctx, f)
		}
	}
	return nil
}

func (s *Server) handleListRDP(w http.ResponseWriter, r *http.Request) {
	u, err := s.userFromRequest(r)
	if err != nil {
		writeErr(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	pubHost := s.publicHostForRequest(r)
	clientIP := clientIPFromRequest(r)
	enabled := s.RDPGate != nil && s.RDPGate.Enabled()
	var portRange string
	var sessions []rdpSessionDTO
	if enabled {
		portRange = s.RDPGate.PortRangeString()
		raw := s.RDPGate.ListForOwner(u.ID)
		sessions = make([]rdpSessionDTO, 0, len(raw))
		for _, item := range raw {
			sessions = append(sessions, toRDPSessionDTO(item, pubHost))
		}
	} else {
		sessions = []rdpSessionDTO{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"enabled":     enabled,
		"public_host": pubHost,
		"client_ip":   clientIP,
		"port_range":  portRange,
		"sessions":    sessions,
	})
}

func (s *Server) handleOpenRDP(w http.ResponseWriter, r *http.Request) {
	u, err := s.userFromRequest(r)
	if err != nil {
		writeErr(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if s.RDPGate == nil || !s.RDPGate.Enabled() {
		writeErr(w, http.StatusServiceUnavailable, "RDP 端口池未配置（请在 Center 设置 SOCKET_TERM_RDP_PORTS）")
		return
	}
	var req openRDPRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json")
		return
	}
	if req.HostID <= 0 {
		writeErr(w, http.StatusBadRequest, "host_id required")
		return
	}
	if req.TargetPort == 0 {
		req.TargetPort = rdpgate.DefaultTargetPort
	}
	if req.TargetPort < 1 || req.TargetPort > 65535 {
		writeErr(w, http.StatusBadRequest, "invalid target_port")
		return
	}

	h, err := s.Store.GetHostForOwner(r.Context(), req.HostID, u.ID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "host not found")
			return
		}
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	if s.Vault == nil {
		writeErr(w, http.StatusInternalServerError, "vault not configured")
		return
	}
	raw, err := s.Vault.Open(h.SecretBlob)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "decrypt credentials failed")
		return
	}
	sec, err := terminal.ParseSecretJSON(raw)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "bad credentials payload")
		return
	}

	permanent := req.TTLMinutes <= 0
	if req.Permanent != nil {
		permanent = *req.Permanent
	}
	ttl := rdpgate.DefaultTTL
	if !permanent && req.TTLMinutes > 0 {
		ttl = time.Duration(req.TTLMinutes) * time.Minute
	}

	clientIP := clientIPFromRequest(r)
	restrictIP := !permanent
	if req.RestrictIP != nil {
		restrictIP = *req.RestrictIP
	}
	allowedIP := ""
	if restrictIP && clientIP != "" {
		allowedIP = clientIP
	}

	dialer := s.TunnelDialer
	if dialer == nil {
		dialer = sshTunnelDialer{}
	}
	hostSnap := h
	secSnap := sec

	info, err := s.RDPGate.Open(rdpgate.OpenRequest{
		OwnerUserID: u.ID,
		HostID:      h.ID,
		HostName:    h.Name,
		TargetPort:  req.TargetPort,
		Permanent:   permanent,
		TTL:         ttl,
		AllowedIP:   allowedIP,
		Dial: func(targetPort int) (net.Conn, error) {
			return dialer.Dial(hostSnap, secSnap, targetPort)
		},
	})
	if err != nil {
		if errors.Is(err, rdpgate.ErrNoFreePorts) {
			writeErr(w, http.StatusServiceUnavailable, "没有可用的 RDP 端口，请先关闭其他已开启的入口")
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}

	if permanent {
		_ = s.Store.UpsertRDPForward(r.Context(), store.RDPForward{
			ID:          info.ID,
			OwnerUserID: u.ID,
			HostID:      h.ID,
			ListenPort:  info.ListenPort,
			TargetPort:  info.TargetPort,
			AllowedIP:   info.AllowedIP,
		})
	} else {
		_ = s.Store.DeleteRDPForwardByHostPort(r.Context(), u.ID, h.ID, info.TargetPort)
	}

	pubHost := s.publicHostForRequest(r)
	writeJSON(w, http.StatusOK, map[string]any{
		"public_host": pubHost,
		"client_ip":   clientIP,
		"session":     toRDPSessionDTO(info, pubHost),
	})
}

func (s *Server) handleCloseRDP(w http.ResponseWriter, r *http.Request) {
	u, err := s.userFromRequest(r)
	if err != nil {
		writeErr(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeErr(w, http.StatusBadRequest, "missing id")
		return
	}
	if s.RDPGate == nil {
		writeErr(w, http.StatusNotFound, "not found")
		return
	}
	if err := s.RDPGate.Close(u.ID, id); err != nil {
		if errors.Is(err, rdpgate.ErrSessionMissing) {
			writeErr(w, http.StatusNotFound, "not found")
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = s.Store.DeleteRDPForward(r.Context(), id, u.ID)
	w.WriteHeader(http.StatusNoContent)
}

func toRDPSessionDTO(info rdpgate.SessionInfo, pubHost string) rdpSessionDTO {
	addr := net.JoinHostPort(pubHost, strconv.Itoa(info.ListenPort))
	if pubHost == "" {
		addr = ":" + strconv.Itoa(info.ListenPort)
	}
	return rdpSessionDTO{
		SessionInfo:   info,
		PublicAddress: addr,
	}
}

func (s *Server) publicHostForRequest(r *http.Request) string {
	if strings.TrimSpace(s.RDPPublicHost) != "" {
		return strings.TrimSpace(s.RDPPublicHost)
	}
	host := strings.TrimSpace(r.Host)
	if host == "" {
		return ""
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		return h
	}
	return strings.Trim(host, "[]")
}

func clientIPFromRequest(r *http.Request) string {
	remoteHost := r.RemoteAddr
	if h, _, err := net.SplitHostPort(remoteHost); err == nil {
		remoteHost = h
	}
	remoteIP := net.ParseIP(strings.Trim(remoteHost, "[]"))
	// Trust reverse-proxy headers only when the immediate peer is loopback.
	if remoteIP != nil && remoteIP.IsLoopback() {
		if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
			if ip := net.ParseIP(xri); ip != nil {
				return ip.String()
			}
		}
		if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
			first := strings.TrimSpace(strings.Split(xff, ",")[0])
			if ip := net.ParseIP(first); ip != nil {
				return ip.String()
			}
		}
	}
	if remoteIP != nil {
		return remoteIP.String()
	}
	return ""
}
