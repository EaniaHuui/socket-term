//go:build live

package terminal_test

import (
	"database/sql"
	"os"
	"testing"
	"time"

	"github.com/EaniaHuui/socket-term/center/internal/terminal"
	"github.com/EaniaHuui/socket-term/center/internal/vault"
	_ "modernc.org/sqlite"
)

func TestLiveSSHFromStoredHost(t *testing.T) {
	master := os.Getenv("SOCKET_TERM_MASTER_KEY")
	dbPath := os.Getenv("SOCKET_TERM_DB")
	if master == "" || dbPath == "" {
		t.Skip("need SOCKET_TERM_MASTER_KEY and SOCKET_TERM_DB")
	}
	v, err := vault.New(master)
	if err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var addr, user, blob string
	var port int
	if err := db.QueryRow(`SELECT address, port, ssh_username, secret_blob FROM hosts ORDER BY id LIMIT 1`).
		Scan(&addr, &port, &user, &blob); err != nil {
		t.Fatal(err)
	}
	raw, err := v.Open(blob)
	if err != nil {
		t.Fatalf("decrypt: %v", err)
	}
	sec, err := terminal.ParseSecretJSON(raw)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("dial %s@%s:%d pass_len=%d key_len=%d", user, addr, port, len(sec.Password), len(sec.PrivateKey))
	sess, err := terminal.Open(terminal.DialInfo{
		Address: addr, Port: port, Username: user, Secret: sec, DialTimeout: 8 * time.Second,
	})
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer sess.Close()
	_, _ = sess.Stdin().Write([]byte("echo LIVE_OK\n"))
	buf := make([]byte, 4096)
	deadline := time.After(4 * time.Second)
	for {
		select {
		case <-deadline:
			t.Fatal("no output")
		default:
		}
		n, err := sess.Stdout().Read(buf)
		if n > 0 {
			t.Logf("out: %q", string(buf[:n]))
			return
		}
		if err != nil {
			t.Fatal(err)
		}
	}
}
