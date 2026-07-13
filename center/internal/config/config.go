package config

import (
	"fmt"
	"os"
	"strings"
)

// Config holds process configuration from the environment.
type Config struct {
	Listen     string
	DBPath     string
	AdminUser  string
	AdminPass  string
	MasterKey  string
	ContentPSK string // optional app-layer terminal encryption (out-of-band PSK)
	SessionTTL int    // hours; 0 means default
}

func Load() (Config, error) {
	cfg := Config{
		Listen:     envOr("SOCKET_TERM_LISTEN", "127.0.0.1:7800"),
		DBPath:     envOr("SOCKET_TERM_DB", "socket-term.db"),
		AdminUser:  strings.TrimSpace(os.Getenv("SOCKET_TERM_ADMIN_USER")),
		AdminPass:  os.Getenv("SOCKET_TERM_ADMIN_PASSWORD"),
		MasterKey:  strings.TrimSpace(os.Getenv("SOCKET_TERM_MASTER_KEY")),
		ContentPSK: os.Getenv("SOCKET_TERM_CONTENT_PSK"),
		SessionTTL: 24 * 7,
	}
	if cfg.AdminUser == "" || cfg.AdminPass == "" {
		return Config{}, fmt.Errorf("SOCKET_TERM_ADMIN_USER and SOCKET_TERM_ADMIN_PASSWORD are required for bootstrap")
	}
	if cfg.MasterKey == "" {
		return Config{}, fmt.Errorf("SOCKET_TERM_MASTER_KEY is required")
	}
	return cfg, nil
}

func envOr(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}
