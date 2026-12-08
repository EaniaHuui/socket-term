package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/EaniaHuui/socket-term/center/internal/contentcrypto"
	"github.com/EaniaHuui/socket-term/center/internal/rdpgate"
	"github.com/EaniaHuui/socket-term/center/internal/store"
	"github.com/EaniaHuui/socket-term/center/internal/vault"
	"golang.org/x/crypto/bcrypt"
)

type Server struct {
	Store      *store.Store
	Vault      *vault.Vault
	Content    *contentcrypto.Box // nil = terminal frames are plaintext JSON
	SessionTTL time.Duration
	Now        func() time.Time
	// TunnelDialer opens the SSH-forwarded TCP channel for on-demand RDP gates.
	// nil falls back to sshTunnelDialer; tests swap it for a fake.
	TunnelDialer  TunnelDialer
	RDPGate       *rdpgate.Manager
	RDPPublicHost string
	mux           *http.ServeMux
}

func New(st *store.Store, v *vault.Vault, content *contentcrypto.Box, sessionTTL time.Duration) *Server {
	if sessionTTL <= 0 {
		sessionTTL = 7 * 24 * time.Hour
	}
	s := &Server{
		Store:      st,
		Vault:      v,
		Content:    content,
		SessionTTL: sessionTTL,
		Now:        time.Now,
		mux:        http.NewServeMux(),
	}
	s.routes()
	return s
}

func (s *Server) Handler() http.Handler {
	return s.mux
}

func (s *Server) routes() {
	s.mux.HandleFunc("GET /api/v1/health", s.handleHealth)
	s.mux.HandleFunc("POST /api/v1/auth/login", s.handleLogin)
	s.mux.HandleFunc("GET /api/v1/me", s.handleMe)
	s.mux.HandleFunc("POST /api/v1/users", s.handleCreateUser)
	s.mux.HandleFunc("GET /api/v1/hosts", s.handleListHosts)
	s.mux.HandleFunc("POST /api/v1/hosts", s.handleCreateHost)
	s.mux.HandleFunc("GET /api/v1/hosts/{id}", s.handleGetHost)
	s.mux.HandleFunc("PUT /api/v1/hosts/{id}", s.handleUpdateHost)
	s.mux.HandleFunc("DELETE /api/v1/hosts/{id}", s.handleDeleteHost)
	s.mux.Handle("/api/v1/terminal", s.terminalWSHandler())
	s.mux.HandleFunc("GET /api/v1/rdp", s.handleListRDP)
	s.mux.HandleFunc("POST /api/v1/rdp", s.handleOpenRDP)
	s.mux.HandleFunc("DELETE /api/v1/rdp/{id}", s.handleCloseRDP)
	s.routesSecurity()
	// Optional static smoke UI (ticket 05/06 desktop client is the real product surface).
	s.mux.Handle("GET /ui/", http.StripPrefix("/ui/", http.FileServer(http.Dir(webDir()))))
}

func webDir() string {
	// Walk up from cwd to find repo web/ ; fallback to ./web
	candidates := []string{"web", "../web", "../../web"}
	for _, c := range candidates {
		if st, err := os.Stat(c); err == nil && st.IsDir() {
			return c
		}
	}
	return "web"
}

// BootstrapAdmin creates the first admin when the user table is empty.
func (s *Server) BootstrapAdmin(ctx context.Context, username, password string) error {
	n, err := s.Store.CountUsers(ctx)
	if err != nil {
		return err
	}
	if n > 0 {
		return nil
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return err
	}
	_, err = s.Store.CreateUser(ctx, username, string(hash), true)
	return err
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status":             "ok",
		"content_encryption": s.ContentEncryption(),
	})
}

type loginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

type userDTO struct {
	ID       int64  `json:"id"`
	Username string `json:"username"`
	IsAdmin  bool   `json:"is_admin"`
}

type loginResponse struct {
	Token string  `json:"token"`
	User  userDTO `json:"user"`
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req loginRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json")
		return
	}
	req.Username = strings.TrimSpace(req.Username)
	if req.Username == "" || req.Password == "" {
		writeErr(w, http.StatusBadRequest, "username and password required")
		return
	}

	u, err := s.Store.FindUserByUsername(r.Context(), req.Username)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeErr(w, http.StatusUnauthorized, "invalid credentials")
			return
		}
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	if bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(req.Password)) != nil {
		writeErr(w, http.StatusUnauthorized, "invalid credentials")
		return
	}

	token, err := newToken()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	exp := s.Now().UTC().Add(s.SessionTTL)
	if err := s.Store.CreateSession(r.Context(), token, u.ID, exp); err != nil {
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"token":              token,
		"user":               toDTO(u),
		"content_encryption": s.ContentEncryption(),
	})
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	u, err := s.userFromRequest(r)
	if err != nil {
		writeErr(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"user": toDTO(u)})
}

type createUserRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
	IsAdmin  bool   `json:"is_admin"`
}

func (s *Server) handleCreateUser(w http.ResponseWriter, r *http.Request) {
	actor, err := s.userFromRequest(r)
	if err != nil {
		writeErr(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if !actor.IsAdmin {
		writeErr(w, http.StatusForbidden, "admin required")
		return
	}
	var req createUserRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json")
		return
	}
	req.Username = strings.TrimSpace(req.Username)
	if req.Username == "" || req.Password == "" {
		writeErr(w, http.StatusBadRequest, "username and password required")
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcrypt.DefaultCost)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	u, err := s.Store.CreateUser(r.Context(), req.Username, string(hash), req.IsAdmin)
	if err != nil {
		if errors.Is(err, store.ErrAlreadyExists) {
			writeErr(w, http.StatusConflict, "username taken")
			return
		}
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"user": toDTO(u)})
}

type hostSecretPayload struct {
	Password       string `json:"password,omitempty"`
	PrivateKey     string `json:"private_key,omitempty"`
	KeyPassphrase  string `json:"key_passphrase,omitempty"`
}

type hostRequest struct {
	Name          string `json:"name"`
	Address       string `json:"address"`
	Port          int    `json:"port"`
	SSHUsername   string `json:"ssh_username"`
	Password      string `json:"password"`
	PrivateKey    string `json:"private_key"`
	KeyPassphrase string `json:"key_passphrase"`
}

type hostDTO struct {
	ID            int64  `json:"id"`
	Name          string `json:"name"`
	Address       string `json:"address"`
	Port          int    `json:"port"`
	SSHUsername   string `json:"ssh_username"`
	HasPassword   bool   `json:"has_password"`
	HasPrivateKey bool   `json:"has_private_key"`
	CreatedAt     string `json:"created_at"`
	UpdatedAt     string `json:"updated_at"`
}

func (s *Server) handleListHosts(w http.ResponseWriter, r *http.Request) {
	u, err := s.userFromRequest(r)
	if err != nil {
		writeErr(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	hosts, err := s.Store.ListHostsByOwner(r.Context(), u.ID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	out := make([]hostDTO, 0, len(hosts))
	for _, h := range hosts {
		out = append(out, hostToDTO(h))
	}
	writeJSON(w, http.StatusOK, map[string]any{"hosts": out})
}

func (s *Server) handleCreateHost(w http.ResponseWriter, r *http.Request) {
	u, err := s.userFromRequest(r)
	if err != nil {
		writeErr(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if s.Vault == nil {
		writeErr(w, http.StatusInternalServerError, "vault not configured")
		return
	}
	var req hostRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json")
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	req.Address = strings.TrimSpace(req.Address)
	req.SSHUsername = strings.TrimSpace(req.SSHUsername)
	if req.Name == "" || req.Address == "" || req.SSHUsername == "" {
		writeErr(w, http.StatusBadRequest, "name, address, ssh_username required")
		return
	}
	if req.Password == "" && req.PrivateKey == "" {
		writeErr(w, http.StatusBadRequest, "password or private_key required")
		return
	}
	if req.Port <= 0 {
		req.Port = 22
	}
	blob, err := s.sealSecrets(req.Password, req.PrivateKey, req.KeyPassphrase)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	h, err := s.Store.CreateHost(r.Context(), store.HostCreate{
		OwnerUserID:   u.ID,
		Name:          req.Name,
		Address:       req.Address,
		Port:          req.Port,
		SSHUsername:   req.SSHUsername,
		HasPassword:   req.Password != "",
		HasPrivateKey: req.PrivateKey != "",
		SecretBlob:    blob,
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"host": hostToDTO(h)})
}

func (s *Server) handleGetHost(w http.ResponseWriter, r *http.Request) {
	u, err := s.userFromRequest(r)
	if err != nil {
		writeErr(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid id")
		return
	}
	h, err := s.Store.GetHostForOwner(r.Context(), id, u.ID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "not found")
			return
		}
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"host": hostToDTO(h)})
}

func (s *Server) handleUpdateHost(w http.ResponseWriter, r *http.Request) {
	u, err := s.userFromRequest(r)
	if err != nil {
		writeErr(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid id")
		return
	}
	h, err := s.Store.GetHostForOwner(r.Context(), id, u.ID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "not found")
			return
		}
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	var req hostRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json")
		return
	}
	if strings.TrimSpace(req.Name) != "" {
		h.Name = strings.TrimSpace(req.Name)
	}
	if strings.TrimSpace(req.Address) != "" {
		h.Address = strings.TrimSpace(req.Address)
	}
	if strings.TrimSpace(req.SSHUsername) != "" {
		h.SSHUsername = strings.TrimSpace(req.SSHUsername)
	}
	if req.Port > 0 {
		h.Port = req.Port
	}
	// Only rotate secrets when provided.
	if req.Password != "" || req.PrivateKey != "" {
		// Merge with existing secret payload when only one field is sent.
		existing := hostSecretPayload{}
		if h.SecretBlob != "" && s.Vault != nil {
			raw, err := s.Vault.Open(h.SecretBlob)
			if err == nil {
				_ = json.Unmarshal(raw, &existing)
			}
		}
		if req.Password != "" {
			existing.Password = req.Password
			h.HasPassword = true
		}
		if req.PrivateKey != "" {
			existing.PrivateKey = req.PrivateKey
			h.HasPrivateKey = true
		}
		if req.KeyPassphrase != "" {
			existing.KeyPassphrase = req.KeyPassphrase
		}
		blob, err := s.Vault.Seal(mustJSON(existing))
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "internal error")
			return
		}
		h.SecretBlob = blob
	}
	if err := s.Store.UpdateHost(r.Context(), h); err != nil {
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"host": hostToDTO(h)})
}

func (s *Server) handleDeleteHost(w http.ResponseWriter, r *http.Request) {
	u, err := s.userFromRequest(r)
	if err != nil {
		writeErr(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid id")
		return
	}
	if err := s.Store.DeleteHost(r.Context(), id, u.ID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "not found")
			return
		}
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	if s.RDPGate != nil {
		s.RDPGate.CloseForHost(u.ID, id)
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) sealSecrets(password, privateKey, passphrase string) (string, error) {
	payload := hostSecretPayload{
		Password:      password,
		PrivateKey:    privateKey,
		KeyPassphrase: passphrase,
	}
	return s.Vault.Seal(mustJSON(payload))
}

func mustJSON(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}

func hostToDTO(h store.Host) hostDTO {
	return hostDTO{
		ID:            h.ID,
		Name:          h.Name,
		Address:       h.Address,
		Port:          h.Port,
		SSHUsername:   h.SSHUsername,
		HasPassword:   h.HasPassword,
		HasPrivateKey: h.HasPrivateKey,
		CreatedAt:     h.CreatedAt.UTC().Format(time.RFC3339),
		UpdatedAt:     h.UpdatedAt.UTC().Format(time.RFC3339),
	}
}

func (s *Server) userFromRequest(r *http.Request) (store.User, error) {
	h := r.Header.Get("Authorization")
	if h == "" {
		return store.User{}, store.ErrUnauthorized
	}
	const prefix = "Bearer "
	if !strings.HasPrefix(h, prefix) {
		return store.User{}, store.ErrUnauthorized
	}
	token := strings.TrimSpace(strings.TrimPrefix(h, prefix))
	if token == "" {
		return store.User{}, store.ErrUnauthorized
	}
	return s.Store.FindSessionUser(r.Context(), token, s.Now().UTC())
}

func toDTO(u store.User) userDTO {
	return userDTO{ID: u.ID, Username: u.Username, IsAdmin: u.IsAdmin}
}

func newToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
