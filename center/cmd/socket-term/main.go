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

	srv := server.New(st, vlt, time.Duration(cfg.SessionTTL)*time.Hour)
	ctx := context.Background()
	if err := srv.BootstrapAdmin(ctx, cfg.AdminUser, cfg.AdminPass); err != nil {
		log.Fatalf("bootstrap admin: %v", err)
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
	log.Printf("socket-term center listening on http://%s", ln.Addr())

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
	_ = httpServer.Shutdown(shutdownCtx)
}
