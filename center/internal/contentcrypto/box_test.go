package contentcrypto_test

import (
	"encoding/json"
	"testing"

	"github.com/EaniaHuui/socket-term/center/internal/contentcrypto"
)

func TestRoundTrip(t *testing.T) {
	b, err := contentcrypto.NewFromPSK("shared-lab-psk")
	if err != nil || b == nil {
		t.Fatal(err)
	}
	plain := []byte(`{"type":"input","data":"echo hi\n"}`)
	env, err := b.SealJSON(plain)
	if err != nil {
		t.Fatal(err)
	}
	if string(env) == string(plain) {
		t.Fatal("envelope equals plaintext")
	}
	out, err := b.OpenJSON(env, true)
	if err != nil {
		t.Fatal(err)
	}
	if string(out) != string(plain) {
		t.Fatalf("got %s", out)
	}
}

func TestWrongPSKFails(t *testing.T) {
	a, _ := contentcrypto.NewFromPSK("a")
	b, _ := contentcrypto.NewFromPSK("b")
	env, err := a.SealJSON([]byte(`{"type":"output","data":"x"}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.OpenJSON(env, true); err == nil {
		t.Fatal("expected decrypt failure")
	}
}

func TestRequireRejectsPlaintext(t *testing.T) {
	box, _ := contentcrypto.NewFromPSK("psk")
	_, err := box.OpenJSON([]byte(`{"type":"input","data":"x"}`), true)
	if err != contentcrypto.ErrPlaintext {
		t.Fatalf("got %v", err)
	}
}

func TestEmptyPSKDisables(t *testing.T) {
	b, err := contentcrypto.NewFromPSK("")
	if err != nil || b != nil {
		t.Fatalf("want nil box, got %v %v", b, err)
	}
}

func TestEnvelopeShape(t *testing.T) {
	box, _ := contentcrypto.NewFromPSK("psk")
	env, _ := box.SealJSON([]byte(`{"type":"exit"}`))
	var m map[string]any
	if err := json.Unmarshal(env, &m); err != nil {
		t.Fatal(err)
	}
	if m["e"].(float64) != 1 || m["n"] == "" || m["c"] == "" {
		t.Fatalf("bad envelope %v", m)
	}
}
