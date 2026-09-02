package terminal

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"strconv"
	"time"

	"golang.org/x/crypto/ssh"
)

// Secret holds decrypted SSH materials for a Host.
type Secret struct {
	Password      string `json:"password"`
	PrivateKey    string `json:"private_key"`
	KeyPassphrase string `json:"key_passphrase"`
}

// DialInfo is enough to open an SSH shell.
type DialInfo struct {
	Address     string
	Port        int
	Username    string
	Secret      Secret
	DialTimeout time.Duration
}

// Session is an interactive SSH shell stream.
type Session struct {
	client  *ssh.Client
	session *ssh.Session
	stdin   io.WriteCloser
	stdout  io.Reader
	stderr  io.Reader
}

func Open(info DialInfo) (*Session, error) {
	if info.Port <= 0 {
		info.Port = 22
	}
	if info.DialTimeout <= 0 {
		info.DialTimeout = 15 * time.Second
	}
	auth, err := authMethods(info.Secret)
	if err != nil {
		return nil, err
	}
	cfg := &ssh.ClientConfig{
		User:            info.Username,
		Auth:            auth,
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), // MVP: record fingerprints later
		Timeout:         info.DialTimeout,
	}
	addr := net.JoinHostPort(info.Address, strconv.Itoa(info.Port))
	client, err := ssh.Dial("tcp", addr, cfg)
	if err != nil {
		return nil, fmt.Errorf("ssh dial: %w", err)
	}
	sess, err := client.NewSession()
	if err != nil {
		_ = client.Close()
		return nil, fmt.Errorf("ssh session: %w", err)
	}
	modes := ssh.TerminalModes{
		ssh.ECHO:          1,
		ssh.TTY_OP_ISPEED: 14400,
		ssh.TTY_OP_OSPEED: 14400,
	}
	if err := sess.RequestPty("xterm-256color", 40, 120, modes); err != nil {
		_ = sess.Close()
		_ = client.Close()
		return nil, fmt.Errorf("request pty: %w", err)
	}
	stdin, err := sess.StdinPipe()
	if err != nil {
		_ = sess.Close()
		_ = client.Close()
		return nil, err
	}
	stdout, err := sess.StdoutPipe()
	if err != nil {
		_ = sess.Close()
		_ = client.Close()
		return nil, err
	}
	stderr, err := sess.StderrPipe()
	if err != nil {
		_ = sess.Close()
		_ = client.Close()
		return nil, err
	}
	if err := sess.Shell(); err != nil {
		_ = sess.Close()
		_ = client.Close()
		return nil, fmt.Errorf("shell: %w", err)
	}
	return &Session{client: client, session: sess, stdin: stdin, stdout: stdout, stderr: stderr}, nil
}

func authMethods(sec Secret) ([]ssh.AuthMethod, error) {
	var methods []ssh.AuthMethod
	if sec.PrivateKey != "" {
		var signer ssh.Signer
		var err error
		if sec.KeyPassphrase != "" {
			signer, err = ssh.ParsePrivateKeyWithPassphrase([]byte(sec.PrivateKey), []byte(sec.KeyPassphrase))
		} else {
			signer, err = ssh.ParsePrivateKey([]byte(sec.PrivateKey))
		}
		if err != nil {
			return nil, fmt.Errorf("parse private key: %w", err)
		}
		methods = append(methods, ssh.PublicKeys(signer))
	}
	if sec.Password != "" {
		methods = append(methods, ssh.Password(sec.Password))
	}
	if len(methods) == 0 {
		return nil, fmt.Errorf("no ssh auth methods")
	}
	return methods, nil
}

func (s *Session) Stdin() io.WriteCloser  { return s.stdin }
func (s *Session) Stdout() io.Reader      { return s.stdout }
func (s *Session) Stderr() io.Reader      { return s.stderr }
func (s *Session) Wait() error           { return s.session.Wait() }

func (s *Session) Resize(rows, cols int) error {
	if rows <= 0 {
		rows = 40
	}
	if cols <= 0 {
		cols = 120
	}
	return s.session.WindowChange(rows, cols)
}

func (s *Session) Close() error {
	var err error
	if s.session != nil {
		err = s.session.Close()
	}
	if s.client != nil {
		if e := s.client.Close(); e != nil && err == nil {
			err = e
		}
	}
	return err
}

// ParseSecretJSON unmarshals vault plaintext into Secret.
func ParseSecretJSON(raw []byte) (Secret, error) {
	var sec Secret
	if err := json.Unmarshal(raw, &sec); err != nil {
		return Secret{}, err
	}
	return sec, nil
}

// tunnelConn couples the forwarded channel with its parent SSH client so that
// closing the tunnel also tears down the underlying connection.
type tunnelConn struct {
	net.Conn
	client *ssh.Client
}

func (t tunnelConn) Close() error {
	t.Conn.Close()
	return t.client.Close()
}

// DialTCPTunnel opens an SSH connection to the host and forwards a direct-tcpip
// channel to target (host:port as seen from the SSH host). Used for tunneling
// binary protocols such as VNC/RFB through the Center.
func DialTCPTunnel(info DialInfo, target string) (net.Conn, error) {
	if info.Port <= 0 {
		info.Port = 22
	}
	if info.DialTimeout <= 0 {
		info.DialTimeout = 15 * time.Second
	}
	auth, err := authMethods(info.Secret)
	if err != nil {
		return nil, err
	}
	cfg := &ssh.ClientConfig{
		User:            info.Username,
		Auth:            auth,
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), // MVP: record fingerprints later
		Timeout:         info.DialTimeout,
	}
	addr := net.JoinHostPort(info.Address, strconv.Itoa(info.Port))
	client, err := ssh.Dial("tcp", addr, cfg)
	if err != nil {
		return nil, fmt.Errorf("ssh dial: %w", err)
	}
	conn, err := client.Dial("tcp", target)
	if err != nil {
		_ = client.Close()
		return nil, fmt.Errorf("forward dial %s: %w", target, err)
	}
	return tunnelConn{Conn: conn, client: client}, nil
}
