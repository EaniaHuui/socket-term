package rdpgate

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

var (
	ErrDisabled       = errors.New("rdp gate not configured (set SOCKET_TERM_RDP_PORTS)")
	ErrNoFreePorts    = errors.New("no free rdp ports available in configured range")
	ErrSessionMissing = errors.New("rdp session not found")
)

const (
	DefaultTargetPort   = 3389
	DefaultTTL          = 2 * time.Hour
	MinTTL              = 5 * time.Minute
	MaxTTL              = 24 * time.Hour
	maxConnsPerIPPerMin = 30
)

// DialFunc opens the SSH-forwarded TCP channel to 127.0.0.1:targetPort on the
// target host.
type DialFunc func(targetPort int) (net.Conn, error)

// Config configures the TCP port pool exposed by Manager.
type Config struct {
	BindAddr       string // e.g. "0.0.0.0"
	PortMin        int    // inclusive; e.g. 33890
	PortMax        int    // inclusive; e.g. 33899
	AllowEphemeral bool   // tests only: allow PortMin==0 && PortMax==0 -> :0
	Now            func() time.Time
}

// ParsePortRange parses "33890-33899" or "33890". Empty string returns (0, 0, nil).
func ParsePortRange(spec string) (int, int, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return 0, 0, nil
	}
	if !strings.Contains(spec, "-") {
		p, err := strconv.Atoi(spec)
		if err != nil || p < 1 || p > 65535 {
			return 0, 0, fmt.Errorf("invalid port %q", spec)
		}
		return p, p, nil
	}
	parts := strings.Split(spec, "-")
	if len(parts) != 2 {
		return 0, 0, fmt.Errorf("invalid port range %q (expected MIN-MAX)", spec)
	}
	lo, err1 := strconv.Atoi(strings.TrimSpace(parts[0]))
	hi, err2 := strconv.Atoi(strings.TrimSpace(parts[1]))
	if err1 != nil || err2 != nil || lo < 1 || hi > 65535 || lo > hi {
		return 0, 0, fmt.Errorf("invalid port range %q", spec)
	}
	return lo, hi, nil
}

// OpenRequest opens or refreshes an RDP TCP listener.
type OpenRequest struct {
	ID            string // optional; preserved when restoring a permanent forward
	OwnerUserID   int64
	HostID        int64
	HostName      string
	PreferredPort int           // optional; bind this specific port if available
	TargetPort    int           // default 3389
	Permanent     bool          // true = never expires; survives restarts when stored
	TTL           time.Duration // ignored when Permanent is true
	AllowedIP     string        // empty = allow any IP
	Dial          DialFunc
}

// SessionInfo is the public snapshot returned over HTTP.
type SessionInfo struct {
	ID          string `json:"id"`
	HostID      int64  `json:"host_id"`
	HostName    string `json:"host_name"`
	ListenPort  int    `json:"listen_port"`
	TargetPort  int    `json:"target_port"`
	Permanent   bool   `json:"permanent"`
	AllowedIP   string `json:"allowed_ip"`
	CreatedAt   string `json:"created_at"`
	ExpiresAt   string `json:"expires_at,omitempty"`
	ActiveConns int    `json:"active_conns"`
	TotalConns  int64  `json:"total_conns"`
	LastError   string `json:"last_error,omitempty"`
}

type rateWindow struct {
	windowStart time.Time
	count       int
}

type session struct {
	id          string
	ownerUserID int64
	hostID      int64
	hostName    string
	listenPort  int
	targetPort  int
	createdAt   time.Time
	ln          net.Listener
	nowFn       func() time.Time

	mu          sync.Mutex
	permanent   bool
	allowedIP   net.IP
	allowedStr  string
	expiresAt   time.Time
	dial        DialFunc
	timer       *time.Timer
	activeConns int
	totalConns  int64
	lastError   string
	conns       map[net.Conn]struct{}
	rate        map[string]rateWindow
	closed      bool
}

// Manager owns all active RDP TCP gates (permanent and temporary).
type Manager struct {
	cfg       Config
	mu        sync.Mutex
	sessions  map[string]*session
	usedPorts map[int]string
}

func NewManager(cfg Config) *Manager {
	if strings.TrimSpace(cfg.BindAddr) == "" {
		cfg.BindAddr = "0.0.0.0"
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Manager{
		cfg:       cfg,
		sessions:  make(map[string]*session),
		usedPorts: make(map[int]string),
	}
}

func (m *Manager) Enabled() bool {
	if m == nil {
		return false
	}
	if m.cfg.AllowEphemeral && m.cfg.PortMin == 0 && m.cfg.PortMax == 0 {
		return true
	}
	return m.cfg.PortMin > 0 && m.cfg.PortMax >= m.cfg.PortMin
}

func (m *Manager) PortRangeString() string {
	if !m.Enabled() {
		return ""
	}
	if m.cfg.PortMin == 0 && m.cfg.PortMax == 0 {
		return "ephemeral"
	}
	if m.cfg.PortMin == m.cfg.PortMax {
		return strconv.Itoa(m.cfg.PortMin)
	}
	return fmt.Sprintf("%d-%d", m.cfg.PortMin, m.cfg.PortMax)
}

func (m *Manager) Open(req OpenRequest) (SessionInfo, error) {
	if !m.Enabled() {
		return SessionInfo{}, ErrDisabled
	}
	if req.Dial == nil {
		return SessionInfo{}, errors.New("dial function is required")
	}
	if req.TargetPort <= 0 {
		req.TargetPort = DefaultTargetPort
	}
	if req.TargetPort < 1 || req.TargetPort > 65535 {
		return SessionInfo{}, fmt.Errorf("invalid target port %d", req.TargetPort)
	}

	var ttl time.Duration
	var exp time.Time
	now := m.cfg.Now().UTC()
	if !req.Permanent {
		ttl = req.TTL
		if ttl <= 0 {
			ttl = DefaultTTL
		}
		if ttl < MinTTL {
			ttl = MinTTL
		}
		if ttl > MaxTTL {
			ttl = MaxTTL
		}
		exp = now.Add(ttl)
	}

	var allowedIP net.IP
	allowedStr := strings.TrimSpace(req.AllowedIP)
	if allowedStr != "" {
		allowedIP = net.ParseIP(allowedStr)
		if allowedIP == nil {
			return SessionInfo{}, fmt.Errorf("invalid allowed_ip %q", allowedStr)
		}
		allowedStr = allowedIP.String()
	}

	m.mu.Lock()
	// Reuse existing open gate for the same owner + host + target port so saved
	// PC addresses in Windows App stay stable.
	for _, s := range m.sessions {
		if s.ownerUserID == req.OwnerUserID && s.hostID == req.HostID && s.targetPort == req.TargetPort {
			s.mu.Lock()
			if !s.closed {
				s.permanent = req.Permanent
				s.expiresAt = exp
				s.allowedIP = allowedIP
				s.allowedStr = allowedStr
				s.dial = req.Dial
				s.lastError = ""
				if s.timer != nil {
					s.timer.Stop()
					s.timer = nil
				}
				if !req.Permanent {
					id := s.id
					s.timer = time.AfterFunc(ttl, func() {
						m.expireIfDue(id)
					})
				}
				info := s.snapshotLocked()
				s.mu.Unlock()
				m.mu.Unlock()
				log.Printf("rdpgate refreshed id=%s host_id=%d listen=:%d target=127.0.0.1:%d permanent=%v allow=%q",
					info.ID, info.HostID, info.ListenPort, info.TargetPort, info.Permanent, info.AllowedIP)
				return info, nil
			}
			s.mu.Unlock()
		}
	}

	ln, listenPort, err := m.bindPortLocked(req.PreferredPort)
	if err != nil {
		m.mu.Unlock()
		return SessionInfo{}, err
	}
	id := strings.TrimSpace(req.ID)
	if id == "" {
		id = newSessionID()
	}
	s := &session{
		id:          id,
		ownerUserID: req.OwnerUserID,
		hostID:      req.HostID,
		hostName:    req.HostName,
		listenPort:  listenPort,
		targetPort:  req.TargetPort,
		createdAt:   now,
		ln:          ln,
		nowFn:       m.cfg.Now,
		permanent:   req.Permanent,
		allowedIP:   allowedIP,
		allowedStr:  allowedStr,
		expiresAt:   exp,
		dial:        req.Dial,
		conns:       make(map[net.Conn]struct{}),
		rate:        make(map[string]rateWindow),
	}
	if !req.Permanent {
		s.timer = time.AfterFunc(ttl, func() {
			m.expireIfDue(id)
		})
	}
	m.sessions[id] = s
	m.usedPorts[listenPort] = id
	info := s.snapshot()
	m.mu.Unlock()

	log.Printf("rdpgate opened id=%s host_id=%d listen=%s target=127.0.0.1:%d permanent=%v allow=%q",
		info.ID, info.HostID, ln.Addr(), info.TargetPort, info.Permanent, info.AllowedIP)
	go m.acceptLoop(s)
	return info, nil
}

func (m *Manager) bindPortLocked(preferred int) (net.Listener, int, error) {
	if preferred > 0 {
		inRange := m.cfg.AllowEphemeral || (preferred >= m.cfg.PortMin && preferred <= m.cfg.PortMax)
		if inRange {
			if _, taken := m.usedPorts[preferred]; !taken {
				ln, err := net.Listen("tcp", net.JoinHostPort(m.cfg.BindAddr, strconv.Itoa(preferred)))
				if err == nil {
					return ln, preferred, nil
				}
			}
		}
	}
	if m.cfg.AllowEphemeral && m.cfg.PortMin == 0 && m.cfg.PortMax == 0 {
		ln, err := net.Listen("tcp", net.JoinHostPort(m.cfg.BindAddr, "0"))
		if err != nil {
			return nil, 0, err
		}
		port := ln.Addr().(*net.TCPAddr).Port
		return ln, port, nil
	}
	var lastErr error
	for p := m.cfg.PortMin; p <= m.cfg.PortMax; p++ {
		if _, taken := m.usedPorts[p]; taken {
			continue
		}
		ln, err := net.Listen("tcp", net.JoinHostPort(m.cfg.BindAddr, strconv.Itoa(p)))
		if err != nil {
			lastErr = err
			continue
		}
		return ln, p, nil
	}
	if lastErr != nil {
		return nil, 0, fmt.Errorf("%w: %v", ErrNoFreePorts, lastErr)
	}
	return nil, 0, ErrNoFreePorts
}

func (m *Manager) ListForOwner(ownerUserID int64) []SessionInfo {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	var list []*session
	for _, s := range m.sessions {
		if s.ownerUserID == ownerUserID {
			list = append(list, s)
		}
	}
	m.mu.Unlock()

	out := make([]SessionInfo, 0, len(list))
	for _, s := range list {
		out = append(out, s.snapshot())
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].HostID != out[j].HostID {
			return out[i].HostID < out[j].HostID
		}
		return out[i].ListenPort < out[j].ListenPort
	})
	return out
}

func (m *Manager) Close(ownerUserID int64, sessionID string) error {
	if m == nil {
		return ErrSessionMissing
	}
	m.mu.Lock()
	s, ok := m.sessions[sessionID]
	if !ok || s.ownerUserID != ownerUserID {
		m.mu.Unlock()
		return ErrSessionMissing
	}
	delete(m.sessions, sessionID)
	delete(m.usedPorts, s.listenPort)
	m.mu.Unlock()

	s.close()
	log.Printf("rdpgate closed id=%s host_id=%d listen=:%d reason=manual", s.id, s.hostID, s.listenPort)
	return nil
}

func (m *Manager) CloseForHost(ownerUserID, hostID int64) {
	if m == nil {
		return
	}
	m.mu.Lock()
	var toClose []*session
	for id, s := range m.sessions {
		if s.ownerUserID == ownerUserID && s.hostID == hostID {
			delete(m.sessions, id)
			delete(m.usedPorts, s.listenPort)
			toClose = append(toClose, s)
		}
	}
	m.mu.Unlock()

	for _, s := range toClose {
		s.close()
		log.Printf("rdpgate closed id=%s host_id=%d listen=:%d reason=host_deleted", s.id, s.hostID, s.listenPort)
	}
}

func (m *Manager) CloseAll() {
	if m == nil {
		return
	}
	m.mu.Lock()
	toClose := make([]*session, 0, len(m.sessions))
	for id, s := range m.sessions {
		delete(m.sessions, id)
		delete(m.usedPorts, s.listenPort)
		toClose = append(toClose, s)
	}
	m.mu.Unlock()

	for _, s := range toClose {
		s.close()
	}
}

func (m *Manager) expireIfDue(sessionID string) {
	now := m.cfg.Now().UTC()
	m.mu.Lock()
	s, ok := m.sessions[sessionID]
	if !ok {
		m.mu.Unlock()
		return
	}
	s.mu.Lock()
	due := !s.closed && !s.permanent && !now.Before(s.expiresAt)
	s.mu.Unlock()
	if !due {
		m.mu.Unlock()
		return
	}
	delete(m.sessions, sessionID)
	delete(m.usedPorts, s.listenPort)
	m.mu.Unlock()

	s.close()
	log.Printf("rdpgate closed id=%s host_id=%d listen=:%d reason=expired", s.id, s.hostID, s.listenPort)
}

func (m *Manager) acceptLoop(s *session) {
	for {
		clientConn, err := s.ln.Accept()
		if err != nil {
			return
		}
		go s.handleConn(clientConn)
	}
}

func (s *session) handleConn(clientConn net.Conn) {
	defer clientConn.Close()
	if tc, ok := clientConn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}

	peerIP := extractPeerIP(clientConn.RemoteAddr())

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	allowed := s.allowedIP
	dial := s.dial
	rateLimited := !s.allowRateLocked(peerIP)
	s.mu.Unlock()

	if allowed != nil && (peerIP == nil || !allowed.Equal(peerIP)) {
		log.Printf("rdpgate rejected peer=%s (allowed=%s) id=%s listen=:%d",
			clientConn.RemoteAddr(), allowed, s.id, s.listenPort)
		return
	}
	if rateLimited {
		log.Printf("rdpgate rate-limited peer=%s id=%s listen=:%d",
			clientConn.RemoteAddr(), s.id, s.listenPort)
		return
	}

	upstreamConn, err := dial(s.targetPort)
	if err != nil {
		s.mu.Lock()
		s.lastError = err.Error()
		s.mu.Unlock()
		log.Printf("rdpgate dial failed id=%s host_id=%d target=127.0.0.1:%d peer=%s: %v",
			s.id, s.hostID, s.targetPort, clientConn.RemoteAddr(), err)
		return
	}
	defer upstreamConn.Close()

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.lastError = ""
	s.activeConns++
	s.totalConns++
	s.conns[clientConn] = struct{}{}
	s.conns[upstreamConn] = struct{}{}
	s.mu.Unlock()

	defer func() {
		s.mu.Lock()
		delete(s.conns, clientConn)
		delete(s.conns, upstreamConn)
		s.activeConns--
		s.mu.Unlock()
	}()

	log.Printf("rdpgate conn opened id=%s host_id=%d listen=:%d target=127.0.0.1:%d peer=%s",
		s.id, s.hostID, s.listenPort, s.targetPort, clientConn.RemoteAddr())

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(upstreamConn, clientConn)
		_ = upstreamConn.Close()
	}()
	_, _ = io.Copy(clientConn, upstreamConn)
	_ = clientConn.Close()
	wg.Wait()
}

func (s *session) allowRateLocked(peerIP net.IP) bool {
	if peerIP == nil {
		return true
	}
	key := peerIP.String()
	now := s.nowFn()
	// Prune stale entries if map grows large from scanners.
	if len(s.rate) > 256 {
		for k, w := range s.rate {
			if now.Sub(w.windowStart) > time.Minute {
				delete(s.rate, k)
			}
		}
	}
	w := s.rate[key]
	if w.windowStart.IsZero() || now.Sub(w.windowStart) >= time.Minute {
		s.rate[key] = rateWindow{windowStart: now, count: 1}
		return true
	}
	if w.count >= maxConnsPerIPPerMin {
		return false
	}
	w.count++
	s.rate[key] = w
	return true
}

func (s *session) close() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	if s.timer != nil {
		s.timer.Stop()
	}
	conns := make([]net.Conn, 0, len(s.conns))
	for c := range s.conns {
		conns = append(conns, c)
	}
	s.mu.Unlock()

	_ = s.ln.Close()
	for _, c := range conns {
		_ = c.Close()
	}
}

func (s *session) snapshot() SessionInfo {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.snapshotLocked()
}

func (s *session) snapshotLocked() SessionInfo {
	exp := ""
	if !s.permanent && !s.expiresAt.IsZero() {
		exp = s.expiresAt.UTC().Format(time.RFC3339)
	}
	return SessionInfo{
		ID:          s.id,
		HostID:      s.hostID,
		HostName:    s.hostName,
		ListenPort:  s.listenPort,
		TargetPort:  s.targetPort,
		Permanent:   s.permanent,
		AllowedIP:   s.allowedStr,
		CreatedAt:   s.createdAt.UTC().Format(time.RFC3339),
		ExpiresAt:   exp,
		ActiveConns: s.activeConns,
		TotalConns:  s.totalConns,
		LastError:   s.lastError,
	}
}

func extractPeerIP(addr net.Addr) net.IP {
	if addr == nil {
		return nil
	}
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		return net.ParseIP(addr.String())
	}
	return net.ParseIP(host)
}

func newSessionID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
