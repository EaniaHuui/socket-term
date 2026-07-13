package vault_test

import (
	"bytes"
	"testing"

	"github.com/EaniaHuui/socket-term/center/internal/vault"
)

func TestSealOpenRoundTrip(t *testing.T) {
	v, err := vault.New("test-master-key")
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := v.Seal([]byte("ssh-password-secret"))
	if err != nil {
		t.Fatal(err)
	}
	if sealed == "ssh-password-secret" || bytes.Contains([]byte(sealed), []byte("ssh-password")) {
		t.Fatalf("sealed looks like plaintext: %q", sealed)
	}
	plain, err := v.Open(sealed)
	if err != nil {
		t.Fatal(err)
	}
	if string(plain) != "ssh-password-secret" {
		t.Fatalf("got %q", plain)
	}
}

func TestWrongKeyFails(t *testing.T) {
	a, _ := vault.New("key-a")
	b, _ := vault.New("key-b")
	sealed, err := a.Seal([]byte("secret"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.Open(sealed); err == nil {
		t.Fatal("expected decrypt failure")
	}
}
