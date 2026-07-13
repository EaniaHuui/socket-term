package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/EaniaHuui/socket-term/center/internal/server"
	"github.com/EaniaHuui/socket-term/center/internal/store"
	"github.com/EaniaHuui/socket-term/center/internal/vault"
	"golang.org/x/crypto/bcrypt"
)

func newTestServer(t *testing.T) *server.Server {
	t.Helper()
	path := filepath.Join(t.TempDir(), "test.db")
	st, err := store.Open(path)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	v, err := vault.New("test-master-key-for-unit-tests")
	if err != nil {
		t.Fatal(err)
	}
	srv := server.New(st, v, nil, 0)
	if err := srv.BootstrapAdmin(context.Background(), "admin", "secret-pass"); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	return srv
}

func loginToken(t *testing.T, srv *server.Server, user, pass string) string {
	t.Helper()
	body := `{"username":"` + user + `","password":"` + pass + `"}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", bytes.NewBufferString(body))
	rr := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("login status %d body %s", rr.Code, rr.Body.String())
	}
	var resp struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	return resp.Token
}

func TestBootstrapCreatesSingleAdmin(t *testing.T) {
	path := filepath.Join(t.TempDir(), "test.db")
	st, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	v, _ := vault.New("k")
	srv := server.New(st, v, nil, 0)

	if err := srv.BootstrapAdmin(context.Background(), "admin", "secret-pass"); err != nil {
		t.Fatal(err)
	}
	if err := srv.BootstrapAdmin(context.Background(), "admin", "other"); err != nil {
		t.Fatal(err)
	}
	n, err := st.CountUsers(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("want 1 user after double bootstrap, got %d", n)
	}
}

func TestLoginSuccessReturnsToken(t *testing.T) {
	srv := newTestServer(t)
	body := `{"username":"admin","password":"secret-pass"}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", bytes.NewBufferString(body))
	rr := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("status %d body %s", rr.Code, rr.Body.String())
	}
	var resp struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Token == "" {
		t.Fatal("empty token")
	}
}

func TestLoginWrongPasswordFails(t *testing.T) {
	srv := newTestServer(t)
	body := `{"username":"admin","password":"wrong"}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", bytes.NewBufferString(body))
	rr := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("status %d", rr.Code)
	}
	n, err := srv.Store.CountSessions(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("expected no sessions, got %d", n)
	}
}

func TestMeRequiresValidToken(t *testing.T) {
	srv := newTestServer(t)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/me", nil)
	rr := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("missing token: status %d", rr.Code)
	}
	token := loginToken(t, srv, "admin", "secret-pass")
	req = httptest.NewRequest(http.MethodGet, "/api/v1/me", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rr = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("me status %d", rr.Code)
	}
}

func TestHostCRUDAndSecretNotLeaked(t *testing.T) {
	srv := newTestServer(t)
	token := loginToken(t, srv, "admin", "secret-pass")

	createBody := `{
		"name":"local",
		"address":"127.0.0.1",
		"port":22,
		"ssh_username":"deploy",
		"password":"super-secret-ssh-pass"
	}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/hosts", bytes.NewBufferString(createBody))
	req.Header.Set("Authorization", "Bearer "+token)
	rr := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusCreated {
		t.Fatalf("create status %d body %s", rr.Code, rr.Body.String())
	}
	if strings.Contains(rr.Body.String(), "super-secret-ssh-pass") {
		t.Fatal("password leaked in create response")
	}
	var created struct {
		Host struct {
			ID          int64 `json:"id"`
			HasPassword bool  `json:"has_password"`
		} `json:"host"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if !created.Host.HasPassword {
		t.Fatal("expected has_password")
	}

	// SQLite file should not contain plaintext password
	// Open via store path: read raw from DB through list and spot-check file
	req = httptest.NewRequest(http.MethodGet, "/api/v1/hosts", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rr = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("list %d", rr.Code)
	}
	if strings.Contains(rr.Body.String(), "super-secret-ssh-pass") {
		t.Fatal("password leaked in list")
	}

	// ownership isolation: second user cannot see host
	hash, _ := bcrypt.GenerateFromPassword([]byte("other-pass"), bcrypt.DefaultCost)
	if _, err := srv.Store.CreateUser(context.Background(), "other", string(hash), false); err != nil {
		t.Fatal(err)
	}
	otherToken := loginToken(t, srv, "other", "other-pass")
	req = httptest.NewRequest(http.MethodGet, "/api/v1/hosts", nil)
	req.Header.Set("Authorization", "Bearer "+otherToken)
	rr = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)
	var list struct {
		Hosts []any `json:"hosts"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &list)
	if len(list.Hosts) != 0 {
		t.Fatalf("other user saw %d hosts", len(list.Hosts))
	}

	req = httptest.NewRequest(http.MethodDelete, "/api/v1/hosts/"+itoa(created.Host.ID), nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rr = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusNoContent {
		t.Fatalf("delete %d", rr.Code)
	}
}

func TestAdminCreateUser(t *testing.T) {
	srv := newTestServer(t)
	adminTok := loginToken(t, srv, "admin", "secret-pass")
	body := `{"username":"alice","password":"alice-pass"}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/users", bytes.NewBufferString(body))
	req.Header.Set("Authorization", "Bearer "+adminTok)
	rr := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusCreated {
		t.Fatalf("create user %d %s", rr.Code, rr.Body.String())
	}
	// non-admin forbidden
	aliceTok := loginToken(t, srv, "alice", "alice-pass")
	req = httptest.NewRequest(http.MethodPost, "/api/v1/users", bytes.NewBufferString(`{"username":"bob","password":"x"}`))
	req.Header.Set("Authorization", "Bearer "+aliceTok)
	rr = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("want forbidden, got %d", rr.Code)
	}
}

func TestDBDoesNotStorePlainPassword(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "test.db")
	st, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	v, _ := vault.New("test-master-key-for-unit-tests")
	srv := server.New(st, v, nil, 0)
	_ = srv.BootstrapAdmin(context.Background(), "admin", "secret-pass")
	token := loginToken(t, srv, "admin", "secret-pass")
	body := `{"name":"h","address":"1.2.3.4","ssh_username":"root","password":"PLAINTEXT_SSH_PASSWORD_XYZ"}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/hosts", bytes.NewBufferString(body))
	req.Header.Set("Authorization", "Bearer "+token)
	rr := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusCreated {
		t.Fatalf("%d %s", rr.Code, rr.Body.String())
	}
	_ = st.Close()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte("PLAINTEXT_SSH_PASSWORD_XYZ")) {
		t.Fatal("plaintext password found in sqlite file")
	}
}

func itoa(id int64) string {
	return strconv.FormatInt(id, 10)
}
