package server

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"log"
	"net/http"
	"sync"

	"github.com/EaniaHuui/socket-term/center/internal/contentcrypto"
	"github.com/EaniaHuui/socket-term/center/internal/store"
)

// contentMu protects Content box reloads when admin enables/disables PSK.
var contentMu sync.RWMutex

func (s *Server) contentBox() *contentcrypto.Box {
	contentMu.RLock()
	defer contentMu.RUnlock()
	return s.Content
}

func (s *Server) setContentBox(b *contentcrypto.Box) {
	contentMu.Lock()
	s.Content = b
	contentMu.Unlock()
}

// ContentEncryption reports the mode advertised to clients.
func (s *Server) ContentEncryption() string {
	if s.contentBox() != nil {
		return "psk"
	}
	return "off"
}

// LoadContentEncryption restores content PSK from the database (sealed with vault).
func (s *Server) LoadContentEncryption(ctx context.Context) error {
	if s.Vault == nil {
		s.setContentBox(nil)
		return nil
	}
	sealed, ok, err := s.Store.GetSetting(ctx, store.SettingContentPSKSealed)
	if err != nil {
		return err
	}
	if !ok || sealed == "" {
		s.setContentBox(nil)
		return nil
	}
	plain, err := s.Vault.Open(sealed)
	if err != nil {
		return err
	}
	box, err := contentcrypto.NewFromPSK(string(plain))
	if err != nil {
		return err
	}
	s.setContentBox(box)
	return nil
}

func (s *Server) routesSecurity() {
	s.mux.HandleFunc("GET /api/v1/security/content-encryption", s.handleGetContentEncryption)
	s.mux.HandleFunc("POST /api/v1/security/content-encryption/generate", s.handleGenerateContentPSK)
	s.mux.HandleFunc("POST /api/v1/security/content-encryption/disable", s.handleDisableContentEncryption)
}

func (s *Server) handleGetContentEncryption(w http.ResponseWriter, r *http.Request) {
	if _, err := s.userFromRequest(r); err != nil {
		writeErr(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"enabled":            s.ContentEncryption() == "psk",
		"content_encryption": s.ContentEncryption(),
	})
}

func (s *Server) handleGenerateContentPSK(w http.ResponseWriter, r *http.Request) {
	actor, err := s.userFromRequest(r)
	if err != nil {
		writeErr(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if !actor.IsAdmin {
		writeErr(w, http.StatusForbidden, "admin required")
		return
	}
	if s.Vault == nil {
		writeErr(w, http.StatusInternalServerError, "vault not configured")
		return
	}
	psk, err := generatePSK()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	sealed, err := s.Vault.Seal([]byte(psk))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	if err := s.Store.SetSetting(r.Context(), store.SettingContentPSKSealed, sealed); err != nil {
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	box, err := contentcrypto.NewFromPSK(psk)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	s.setContentBox(box)
	log.Printf("content encryption enabled/rotated by admin user_id=%d", actor.ID)
	writeJSON(w, http.StatusOK, map[string]any{
		"content_encryption": "psk",
		"enabled":            true,
		"psk":                psk,
		"warning":            "Copy this PSK now. It will not be shown again. Share it out-of-band with operators who need terminal access.",
	})
}

func (s *Server) handleDisableContentEncryption(w http.ResponseWriter, r *http.Request) {
	actor, err := s.userFromRequest(r)
	if err != nil {
		writeErr(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if !actor.IsAdmin {
		writeErr(w, http.StatusForbidden, "admin required")
		return
	}
	if err := s.Store.DeleteSetting(r.Context(), store.SettingContentPSKSealed); err != nil {
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	s.setContentBox(nil)
	log.Printf("content encryption disabled by admin user_id=%d", actor.ID)
	writeJSON(w, http.StatusOK, map[string]any{
		"content_encryption": "off",
		"enabled":            false,
	})
}

func generatePSK() (string, error) {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
