package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	_ "modernc.org/sqlite"
)

var (
	ErrNotFound      = errors.New("not found")
	ErrUnauthorized  = errors.New("unauthorized")
	ErrAlreadyExists = errors.New("already exists")
)

type User struct {
	ID           int64
	Username     string
	PasswordHash string
	IsAdmin      bool
	CreatedAt    time.Time
}

type Session struct {
	Token     string
	UserID    int64
	ExpiresAt time.Time
}

type Store struct {
	db *sql.DB
}

func Open(path string) (*Store, error) {
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(`PRAGMA foreign_keys = ON`); err != nil {
		_ = db.Close()
		return nil, err
	}
	s := &Store{db: db}
	if err := s.migrate(); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) Close() error {
	return s.db.Close()
}

func (s *Store) migrate() error {
	_, err := s.db.Exec(`
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT NOT NULL UNIQUE COLLATE NOCASE,
  password_hash TEXT NOT NULL,
  is_admin INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
  token TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  expires_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
CREATE TABLE IF NOT EXISTS hosts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  owner_user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  address TEXT NOT NULL,
  port INTEGER NOT NULL DEFAULT 22,
  ssh_username TEXT NOT NULL,
  has_password INTEGER NOT NULL DEFAULT 0,
  has_private_key INTEGER NOT NULL DEFAULT 0,
  secret_blob TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_hosts_owner ON hosts(owner_user_id);
CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS rdp_forwards (
  id TEXT PRIMARY KEY,
  owner_user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  host_id INTEGER NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
  listen_port INTEGER NOT NULL UNIQUE,
  target_port INTEGER NOT NULL DEFAULT 3389,
  allowed_ip TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  UNIQUE(owner_user_id, host_id, target_port)
);
CREATE INDEX IF NOT EXISTS idx_rdp_forwards_owner ON rdp_forwards(owner_user_id);
`)
	return err
}

const SettingContentPSKSealed = "content_psk_sealed"

func (s *Store) GetSetting(ctx context.Context, key string) (string, bool, error) {
	var val string
	err := s.db.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = ?`, key).Scan(&val)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return val, true, nil
}

func (s *Store) SetSetting(ctx context.Context, key, value string) error {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, err := s.db.ExecContext(ctx, `
INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?)
ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
		key, value, now)
	return err
}

func (s *Store) DeleteSetting(ctx context.Context, key string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM settings WHERE key = ?`, key)
	return err
}

func (s *Store) CountUsers(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM users`).Scan(&n)
	return n, err
}

func (s *Store) CreateUser(ctx context.Context, username, passwordHash string, isAdmin bool) (User, error) {
	now := time.Now().UTC()
	admin := 0
	if isAdmin {
		admin = 1
	}
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO users (username, password_hash, is_admin, created_at) VALUES (?, ?, ?, ?)`,
		username, passwordHash, admin, now.Format(time.RFC3339Nano),
	)
	if err != nil {
		if isUniqueViolation(err) {
			return User{}, ErrAlreadyExists
		}
		return User{}, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return User{}, err
	}
	return User{ID: id, Username: username, PasswordHash: passwordHash, IsAdmin: isAdmin, CreatedAt: now}, nil
}

func (s *Store) FindUserByUsername(ctx context.Context, username string) (User, error) {
	var u User
	var admin int
	var created string
	err := s.db.QueryRowContext(ctx,
		`SELECT id, username, password_hash, is_admin, created_at FROM users WHERE username = ? COLLATE NOCASE`,
		username,
	).Scan(&u.ID, &u.Username, &u.PasswordHash, &admin, &created)
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, ErrNotFound
	}
	if err != nil {
		return User{}, err
	}
	u.IsAdmin = admin == 1
	u.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
	return u, nil
}

func (s *Store) FindUserByID(ctx context.Context, id int64) (User, error) {
	var u User
	var admin int
	var created string
	err := s.db.QueryRowContext(ctx,
		`SELECT id, username, password_hash, is_admin, created_at FROM users WHERE id = ?`,
		id,
	).Scan(&u.ID, &u.Username, &u.PasswordHash, &admin, &created)
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, ErrNotFound
	}
	if err != nil {
		return User{}, err
	}
	u.IsAdmin = admin == 1
	u.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
	return u, nil
}

func (s *Store) CreateSession(ctx context.Context, token string, userID int64, expiresAt time.Time) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO sessions (token, user_id, expires_at) VALUES (?, ?, ?)`,
		token, userID, expiresAt.UTC().Format(time.RFC3339Nano),
	)
	return err
}

func (s *Store) FindSessionUser(ctx context.Context, token string, now time.Time) (User, error) {
	var userID int64
	var exp string
	err := s.db.QueryRowContext(ctx,
		`SELECT user_id, expires_at FROM sessions WHERE token = ?`, token,
	).Scan(&userID, &exp)
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, ErrUnauthorized
	}
	if err != nil {
		return User{}, err
	}
	expiresAt, err := time.Parse(time.RFC3339Nano, exp)
	if err != nil {
		return User{}, fmt.Errorf("parse session expiry: %w", err)
	}
	if !expiresAt.After(now) {
		_, _ = s.db.ExecContext(ctx, `DELETE FROM sessions WHERE token = ?`, token)
		return User{}, ErrUnauthorized
	}
	return s.FindUserByID(ctx, userID)
}

func (s *Store) CountSessions(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sessions`).Scan(&n)
	return n, err
}

// Host is a remote machine entry owned by a User.
type Host struct {
	ID            int64
	OwnerUserID   int64
	Name          string
	Address       string
	Port          int
	SSHUsername   string
	HasPassword   bool
	HasPrivateKey bool
	SecretBlob    string
	CreatedAt     time.Time
	UpdatedAt     time.Time
}

type HostCreate struct {
	OwnerUserID   int64
	Name          string
	Address       string
	Port          int
	SSHUsername   string
	HasPassword   bool
	HasPrivateKey bool
	SecretBlob    string
}

func (s *Store) CreateHost(ctx context.Context, in HostCreate) (Host, error) {
	now := time.Now().UTC()
	if in.Port <= 0 {
		in.Port = 22
	}
	hp, hk := 0, 0
	if in.HasPassword {
		hp = 1
	}
	if in.HasPrivateKey {
		hk = 1
	}
	res, err := s.db.ExecContext(ctx, `
INSERT INTO hosts (owner_user_id, name, address, port, ssh_username, has_password, has_private_key, secret_blob, created_at, updated_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		in.OwnerUserID, in.Name, in.Address, in.Port, in.SSHUsername, hp, hk, in.SecretBlob,
		now.Format(time.RFC3339Nano), now.Format(time.RFC3339Nano),
	)
	if err != nil {
		return Host{}, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return Host{}, err
	}
	return Host{
		ID: id, OwnerUserID: in.OwnerUserID, Name: in.Name, Address: in.Address, Port: in.Port,
		SSHUsername: in.SSHUsername, HasPassword: in.HasPassword, HasPrivateKey: in.HasPrivateKey,
		SecretBlob: in.SecretBlob, CreatedAt: now, UpdatedAt: now,
	}, nil
}

func (s *Store) ListHostsByOwner(ctx context.Context, ownerID int64) ([]Host, error) {
	rows, err := s.db.QueryContext(ctx, `
SELECT id, owner_user_id, name, address, port, ssh_username, has_password, has_private_key, secret_blob, created_at, updated_at
FROM hosts WHERE owner_user_id = ? ORDER BY id`, ownerID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Host
	for rows.Next() {
		h, err := scanHost(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

func (s *Store) GetHostForOwner(ctx context.Context, id, ownerID int64) (Host, error) {
	row := s.db.QueryRowContext(ctx, `
SELECT id, owner_user_id, name, address, port, ssh_username, has_password, has_private_key, secret_blob, created_at, updated_at
FROM hosts WHERE id = ? AND owner_user_id = ?`, id, ownerID)
	return scanHost(row)
}

func (s *Store) UpdateHost(ctx context.Context, h Host) error {
	hp, hk := 0, 0
	if h.HasPassword {
		hp = 1
	}
	if h.HasPrivateKey {
		hk = 1
	}
	h.UpdatedAt = time.Now().UTC()
	res, err := s.db.ExecContext(ctx, `
UPDATE hosts SET name=?, address=?, port=?, ssh_username=?, has_password=?, has_private_key=?, secret_blob=?, updated_at=?
WHERE id=? AND owner_user_id=?`,
		h.Name, h.Address, h.Port, h.SSHUsername, hp, hk, h.SecretBlob, h.UpdatedAt.Format(time.RFC3339Nano),
		h.ID, h.OwnerUserID,
	)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) DeleteHost(ctx context.Context, id, ownerID int64) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM hosts WHERE id = ? AND owner_user_id = ?`, id, ownerID)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// RDPForward is a persistent always-on RDP TCP port mapping restored on Center startup.
type RDPForward struct {
	ID          string
	OwnerUserID int64
	HostID      int64
	ListenPort  int
	TargetPort  int
	AllowedIP   string
	CreatedAt   time.Time
}

func (s *Store) UpsertRDPForward(ctx context.Context, f RDPForward) error {
	if f.CreatedAt.IsZero() {
		f.CreatedAt = time.Now().UTC()
	}
	_, err := s.db.ExecContext(ctx, `
INSERT INTO rdp_forwards (id, owner_user_id, host_id, listen_port, target_port, allowed_ip, created_at)
VALUES (?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(owner_user_id, host_id, target_port) DO UPDATE SET
  id = excluded.id,
  listen_port = excluded.listen_port,
  allowed_ip = excluded.allowed_ip`,
		f.ID, f.OwnerUserID, f.HostID, f.ListenPort, f.TargetPort, f.AllowedIP, f.CreatedAt.UTC().Format(time.RFC3339Nano),
	)
	return err
}

func (s *Store) ListAllRDPForwards(ctx context.Context) ([]RDPForward, error) {
	rows, err := s.db.QueryContext(ctx, `
SELECT id, owner_user_id, host_id, listen_port, target_port, allowed_ip, created_at
FROM rdp_forwards ORDER BY listen_port`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []RDPForward
	for rows.Next() {
		var f RDPForward
		var created string
		if err := rows.Scan(&f.ID, &f.OwnerUserID, &f.HostID, &f.ListenPort, &f.TargetPort, &f.AllowedIP, &created); err != nil {
			return nil, err
		}
		f.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
		out = append(out, f)
	}
	return out, rows.Err()
}

func (s *Store) DeleteRDPForward(ctx context.Context, id string, ownerID int64) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM rdp_forwards WHERE id = ? AND owner_user_id = ?`, id, ownerID)
	return err
}

func (s *Store) DeleteRDPForwardByHostPort(ctx context.Context, ownerID, hostID int64, targetPort int) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM rdp_forwards WHERE owner_user_id = ? AND host_id = ? AND target_port = ?`,
		ownerID, hostID, targetPort)
	return err
}

// RawSecretBlob returns sealed secret for internal use (e.g. terminal gateway).
func (s *Store) RawSecretBlob(ctx context.Context, id, ownerID int64) (string, error) {
	var blob string
	err := s.db.QueryRowContext(ctx,
		`SELECT secret_blob FROM hosts WHERE id = ? AND owner_user_id = ?`, id, ownerID,
	).Scan(&blob)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	return blob, err
}

type scannable interface {
	Scan(dest ...any) error
}

func scanHost(row scannable) (Host, error) {
	var h Host
	var hp, hk int
	var created, updated string
	err := row.Scan(&h.ID, &h.OwnerUserID, &h.Name, &h.Address, &h.Port, &h.SSHUsername, &hp, &hk, &h.SecretBlob, &created, &updated)
	if errors.Is(err, sql.ErrNoRows) {
		return Host{}, ErrNotFound
	}
	if err != nil {
		return Host{}, err
	}
	h.HasPassword = hp == 1
	h.HasPrivateKey = hk == 1
	h.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
	h.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updated)
	return h, nil
}

func isUniqueViolation(err error) bool {
	// modernc.org/sqlite and database/sql surface constraint text.
	return err != nil && (contains(err.Error(), "UNIQUE") || contains(err.Error(), "unique"))
}

func contains(s, sub string) bool {
	return len(s) >= len(sub) && (s == sub || len(sub) == 0 ||
		(func() bool {
			for i := 0; i+len(sub) <= len(s); i++ {
				if s[i:i+len(sub)] == sub {
					return true
				}
			}
			return false
		})())
}
