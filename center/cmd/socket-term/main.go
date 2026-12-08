package main

import (
	"context"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/EaniaHuui/socket-term/center/internal/config"
	"github.com/EaniaHuui/socket-term/center/internal/contentcrypto"
	"github.com/EaniaHuui/socket-term/center/internal/rdpgate"
	"github.com/EaniaHuui/socket-term/center/internal/server"
	"github.com/EaniaHuui/socket-term/center/internal/store"
	"github.com/EaniaHuui/socket-term/center/internal/vault"
)

func main() {
	cfg, err := config.Load()
	if err != nil {
		log.Fatalf("config: %v", err)
	}

	st, err := store.Open(cfg.DBPath)
	if err != nil {
		log.Fatalf("store: %v", err)
	}
	defer st.Close()

	vlt, err := vault.New(cfg.MasterKey)
	if err != nil {
		log.Fatalf("vault: %v (set SOCKET_TERM_MASTER_KEY)", err)
	}

	// Content encryption is admin-managed in the UI (stored sealed in SQLite).
	// Env SOCKET_TERM_CONTENT_PSK is optional legacy seed only when DB has no PSK.
	srv := server.New(st, vlt, nil, time.Duration(cfg.SessionTTL)*time.Hour)
	srv.RDPPublicHost = cfg.RDPPublicHost
	if cfg.RDPPortMin > 0 && cfg.RDPPortMax >= cfg.RDPPortMin {
		srv.RDPGate = rdpgate.NewManager(rdpgate.Config{
			BindAddr: cfg.RDPBind,
			PortMin:  cfg.RDPPortMin,
			PortMax:  cfg.RDPPortMax,
		})
	}
	ctx := context.Background()
	if err := srv.BootstrapAdmin(ctx, cfg.AdminUser, cfg.AdminPass); err != nil {
		log.Fatalf("bootstrap admin: %v", err)
	}
	if err := srv.LoadContentEncryption(ctx); err != nil {
		log.Fatalf("load content encryption: %v", err)
	}
	if err := srv.RestoreRDPGates(ctx); err != nil {
		log.Fatalf("restore rdp gates: %v", err)
	}
	if cfg.ContentPSK != "" && srv.ContentEncryption() == "off" {
		// One-time seed from env into DB for advanced deploys; prefer admin UI.
		box, err := contentcrypto.NewFromPSK(cfg.ContentPSK)
		if err != nil {
			log.Fatalf("content crypto: %v", err)
		}
		if box != nil && vlt != nil {
			sealed, err := vlt.Seal([]byte(cfg.ContentPSK))
			if err == nil {
				_ = st.SetSetting(ctx, store.SettingContentPSKSealed, sealed)
				_ = srv.LoadContentEncryption(ctx)
				log.Printf("seeded content PSK from env into database (prefer managing via admin UI)")
			}
		}
	}

	httpServer := &http.Server{
		Addr:              cfg.Listen,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		log.Fatalf("listen %s: %v", cfg.Listen, err)
	}
	log.Printf("socket-term center listening on http://%s (content_encryption=%s rdp_ports=%s)",
		ln.Addr(), srv.ContentEncryption(), rdpPortsLog(srv.RDPGate))

	go func() {
		if err := httpServer.Serve(ln); err != nil && err != http.ErrServerClosed {
			log.Fatalf("serve: %v", err)
		}
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	<-stop

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if srv.RDPGate != nil {
		srv.RDPGate.CloseAll()
	}
	_ = httpServer.Shutdown(shutdownCtx)
}

func rdpPortsLog(m *rdpgate.Manager) string {
	if m == nil || !m.Enabled() {
		return "disabled"
	}
	return m.PortRangeString()
}
