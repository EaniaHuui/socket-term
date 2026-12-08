package config

import (
	"fmt"
	"os"
	"strings"

	"github.com/EaniaHuui/socket-term/center/internal/rdpgate"
)

// Config holds process configuration from the environment.
type Config struct {
	Listen        string
	DBPath        string
	AdminUser     string
	AdminPass     string
	MasterKey     string
	ContentPSK    string // optional app-layer terminal encryption (out-of-band PSK)
	SessionTTL    int    // hours; 0 means default
	RDPBind       string // bind IP for on-demand RDP TCP gates (default 0.0.0.0)
	RDPPortMin    int    // inclusive port pool start (0 = disabled)
	RDPPortMax    int    // inclusive port pool end
	RDPPublicHost string // optional advertised host/IP for RDP clients
}

func Load() (Config, error) {
	rdpLo, rdpHi, err := rdpgate.ParsePortRange(os.Getenv("SOCKET_TERM_RDP_PORTS"))
	if err != nil {
		return Config{}, fmt.Errorf("SOCKET_TERM_RDP_PORTS: %w", err)
	}
	cfg := Config{
		Listen:        envOr("SOCKET_TERM_LISTEN", "127.0.0.1:7800"),
		DBPath:        envOr("SOCKET_TERM_DB", "socket-term.db"),
		AdminUser:     strings.TrimSpace(os.Getenv("SOCKET_TERM_ADMIN_USER")),
		AdminPass:     os.Getenv("SOCKET_TERM_ADMIN_PASSWORD"),
		MasterKey:     strings.TrimSpace(os.Getenv("SOCKET_TERM_MASTER_KEY")),
		ContentPSK:    os.Getenv("SOCKET_TERM_CONTENT_PSK"),
		SessionTTL:    24 * 7,
		RDPBind:       envOr("SOCKET_TERM_RDP_BIND", "0.0.0.0"),
		RDPPortMin:    rdpLo,
		RDPPortMax:    rdpHi,
		RDPPublicHost: strings.TrimSpace(os.Getenv("SOCKET_TERM_RDP_PUBLIC_HOST")),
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
