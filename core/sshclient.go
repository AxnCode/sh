package core

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
	"golang.org/x/net/proxy"
)

// Host-key policy (set once from main before use; read-only thereafter).
var (
	KnownHostsPath  string
	InsecureHostKey bool
	knownHostsMu    sync.Mutex
)

func hostKeyCallback() ssh.HostKeyCallback {
	if InsecureHostKey {
		return ssh.InsecureIgnoreHostKey()
	}
	return func(hostname string, remote net.Addr, key ssh.PublicKey) error {
		if KnownHostsPath == "" {
			return fmt.Errorf("known_hosts path not configured")
		}
		return verifyOrTOFU(KnownHostsPath, hostname, remote, key)
	}
}

func verifyOrTOFU(path, hostname string, remote net.Addr, key ssh.PublicKey) error {
	knownHostsMu.Lock()
	defer knownHostsMu.Unlock()

	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("create known_hosts dir: %w", err)
	}
	if f, err := os.OpenFile(path, os.O_CREATE|os.O_RDONLY, 0o600); err == nil {
		f.Close()
	} else {
		return fmt.Errorf("open known_hosts: %w", err)
	}

	cb, err := knownhosts.New(path)
	if err != nil {
		return fmt.Errorf("parse known_hosts: %w", err)
	}
	vErr := cb(hostname, remote, key)
	if vErr == nil {
		return nil
	}
	var kErr *knownhosts.KeyError
	if errors.As(vErr, &kErr) && len(kErr.Want) == 0 {
		// Unknown host → TOFU append.
		if err := appendKnownHost(path, hostname, remote, key); err != nil {
			return fmt.Errorf("append known_hosts: %w", err)
		}
		log.Printf("known_hosts: recorded new host %s fingerprint %s", hostname, ssh.FingerprintSHA256(key))
		return nil
	}
	return fmt.Errorf("host key verification failed for %s: %w", hostname, vErr)
}

func appendKnownHost(path, hostname string, remote net.Addr, key ssh.PublicKey) error {
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	addrs := []string{knownhosts.Normalize(hostname)}
	if remote != nil {
		if rs := knownhosts.Normalize(remote.String()); rs != addrs[0] {
			addrs = append(addrs, rs)
		}
	}
	_, err = fmt.Fprintln(f, knownhosts.Line(addrs, key))
	return err
}

func DecodedMsgToSSHClient(sshInfo string) (SSHClient, error) {
	client := NewSSHClient()
	decoded, err := base64.StdEncoding.DecodeString(sshInfo)
	if err != nil {
		return client, err
	}
	if err = json.Unmarshal(decoded, &client); err != nil {
		return client, err
	}
	// Normalize: accept both "[::1]" and "::1" styles; storage is bracket-free.
	client.Hostname = strings.TrimSuffix(strings.TrimPrefix(client.Hostname, "["), "]")
	return client, nil
}

func (sclient *SSHClient) GenerateClient() error {
	var (
		auth         []ssh.AuthMethod
		addr         string
		clientConfig *ssh.ClientConfig
		client       *ssh.Client
		config       ssh.Config
		err          error
	)
	auth = make([]ssh.AuthMethod, 0)

	if sclient.LoginType == 0 {
		auth = append(auth, ssh.Password(sclient.Password))
		auth = append(auth, ssh.KeyboardInteractive(
			func(user, instruction string, questions []string, echos []bool) (answers []string, err error) {
				answers = make([]string, len(questions))
				for i := range questions {
					answers[i] = sclient.Password
				}
				return answers, nil
			},
		))
	} else {
		var signer ssh.Signer
		if sclient.Passphrase != "" {
			signer, err = ssh.ParsePrivateKeyWithPassphrase([]byte(sclient.PrivateKey), []byte(sclient.Passphrase))
			if err != nil {
				return fmt.Errorf("failed to parse private key with passphrase: %v", err)
			}
		} else {
			signer, err = ssh.ParsePrivateKey([]byte(sclient.PrivateKey))
			if err != nil {
				return fmt.Errorf("failed to parse private key: %v", err)
			}
		}
		auth = append(auth, ssh.PublicKeys(signer))
	}

	config = ssh.Config{
		Ciphers: []string{"aes128-ctr", "aes192-ctr", "aes256-ctr", "aes128-gcm@openssh.com", "arcfour256", "arcfour128", "aes128-cbc", "3des-cbc", "aes192-cbc", "aes256-cbc"},
	}
	clientConfig = &ssh.ClientConfig{
		User:            sclient.Username,
		Auth:            auth,
		Timeout:         5 * time.Second,
		Config:          config,
		HostKeyCallback: hostKeyCallback(),
	}
	if sclient.Port == 0 {
		sclient.Port = 22
	}
	addr = net.JoinHostPort(sclient.Hostname, strconv.Itoa(sclient.Port))

	if sclient.ProxyHost != "" {
		if sclient.ProxyPort == 0 {
			sclient.ProxyPort = 1080
		}
		proxyAddr := net.JoinHostPort(sclient.ProxyHost, strconv.Itoa(sclient.ProxyPort))
		var proxyAuth *proxy.Auth
		if sclient.ProxyUser != "" {
			proxyAuth = &proxy.Auth{User: sclient.ProxyUser, Password: sclient.ProxyPass}
		}
		dialer, err := proxy.SOCKS5("tcp", proxyAddr, proxyAuth, proxy.Direct)
		if err != nil {
			return fmt.Errorf("failed to create socks5 proxy: %v", err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		var conn net.Conn
		if cd, ok := dialer.(proxy.ContextDialer); ok {
			conn, err = cd.DialContext(ctx, "tcp", addr)
		} else {
			conn, err = dialer.Dial("tcp", addr)
		}
		if err != nil {
			return fmt.Errorf("failed to connect via proxy: %v", err)
		}
		c, chans, reqs, err := ssh.NewClientConn(conn, addr, clientConfig)
		if err != nil {
			conn.Close()
			return fmt.Errorf("failed to ssh handshake via proxy: %v", err)
		}
		sclient.Client = ssh.NewClient(c, chans, reqs)
		return nil
	}

	if client, err = ssh.Dial("tcp", addr, clientConfig); err != nil {
		return fmt.Errorf("failed to connect: %v", err)
	}
	sclient.Client = client
	return nil
}

// TerminalSession represents a single interactive PTY shell over an *ssh.Client
// owned elsewhere (typically the session pool). Closing a TerminalSession does
// NOT close the underlying *ssh.Client.
type TerminalSession struct {
	Session   *ssh.Session
	StdinPipe io.WriteCloser
}

// NewTerminalSession opens a PTY + shell on the given ssh.Client and wires
// its stdout/stderr to the websocket. The client is NOT owned by the returned
// TerminalSession — callers are responsible for the client's lifetime.
func NewTerminalSession(c *ssh.Client, ws *websocket.Conn, rows, cols int) (*TerminalSession, error) {
	sshSession, err := c.NewSession()
	if err != nil {
		return nil, fmt.Errorf("new session: %w", err)
	}
	stdin, err := sshSession.StdinPipe()
	if err != nil {
		sshSession.Close()
		return nil, fmt.Errorf("stdin pipe: %w", err)
	}
	wsOut := &wsOutput{ws: ws}
	sshSession.Stdout = wsOut
	sshSession.Stderr = wsOut
	modes := ssh.TerminalModes{
		ssh.ECHO:          1,
		ssh.TTY_OP_ISPEED: 14400,
		ssh.TTY_OP_OSPEED: 14400,
	}
	if err := sshSession.RequestPty("xterm", rows, cols, modes); err != nil {
		sshSession.Close()
		return nil, fmt.Errorf("request pty: %w", err)
	}
	if err := sshSession.Shell(); err != nil {
		sshSession.Close()
		return nil, fmt.Errorf("shell: %w", err)
	}
	return &TerminalSession{Session: sshSession, StdinPipe: stdin}, nil
}

// Run pumps data between the websocket and the PTY until either side closes,
// or `timeout` elapses. Does NOT close the underlying ssh.Client.
func (ts *TerminalSession) Run(ws *websocket.Conn, timeout time.Duration, closeTip string) {
	stopCh := make(chan struct{})
	go func() {
		_ = ws.SetReadDeadline(time.Now().Add(wsReadDeadline))
		for {
			_, p, err := ws.ReadMessage()
			if err != nil {
				close(stopCh)
				return
			}
			_ = ws.SetReadDeadline(time.Now().Add(wsReadDeadline))
			if string(p) == "ping" {
				continue
			}
			if strings.HasPrefix(string(p), "resize:") {
				parts := strings.Split(string(p), ":")
				if len(parts) != 3 {
					continue
				}
				rows, err1 := strconv.Atoi(parts[1])
				cols, err2 := strconv.Atoi(parts[2])
				if err1 != nil || err2 != nil || rows <= 0 || cols <= 0 {
					continue
				}
				if err := ts.Session.WindowChange(rows, cols); err != nil {
					log.Println(err)
					close(stopCh)
					return
				}
				continue
			}
			if _, err := ts.StdinPipe.Write(p); err != nil {
				close(stopCh)
				return
			}
		}
	}()

	defer func() {
		ws.Close()
		if ts.StdinPipe != nil {
			ts.StdinPipe.Close()
		}
		if ts.Session != nil {
			ts.Session.Close()
		}
		if err := recover(); err != nil {
			log.Println(err)
		}
	}()

	stopTimer := time.NewTimer(timeout)
	defer stopTimer.Stop()

	for {
		select {
		case <-stopCh:
			return
		case <-stopTimer.C:
			_ = ws.SetWriteDeadline(time.Now().Add(wsWriteDeadline))
			ws.WriteMessage(1, []byte(fmt.Sprintf("\033[33m%s\033[0m", closeTip)))
			return
		}
	}
}

func (sclient *SSHClient) InitTerminal(ws *websocket.Conn, rows, cols int) error {
	sshSession, err := sclient.Client.NewSession()
	if err != nil {
		return fmt.Errorf("new session: %w", err)
	}
	stdin, err := sshSession.StdinPipe()
	if err != nil {
		sshSession.Close()
		return fmt.Errorf("stdin pipe: %w", err)
	}
	wsOut := &wsOutput{ws: ws}
	sshSession.Stdout = wsOut
	sshSession.Stderr = wsOut
	modes := ssh.TerminalModes{
		ssh.ECHO:          1,
		ssh.TTY_OP_ISPEED: 14400,
		ssh.TTY_OP_OSPEED: 14400,
	}
	if err := sshSession.RequestPty("xterm", rows, cols, modes); err != nil {
		sshSession.Close()
		return fmt.Errorf("request pty: %w", err)
	}
	if err := sshSession.Shell(); err != nil {
		sshSession.Close()
		return fmt.Errorf("shell: %w", err)
	}
	sclient.Session = sshSession
	sclient.StdinPipe = stdin
	return nil
}

const (
	wsReadDeadline  = 90 * time.Second
	wsWriteDeadline = 15 * time.Second
)

func (sclient *SSHClient) Connect(ws *websocket.Conn, timeout time.Duration, closeTip string) {
	stopCh := make(chan struct{})
	go func() {
		_ = ws.SetReadDeadline(time.Now().Add(wsReadDeadline))
		for {
			_, p, err := ws.ReadMessage()
			if err != nil {
				close(stopCh)
				return
			}
			_ = ws.SetReadDeadline(time.Now().Add(wsReadDeadline))
			if string(p) == "ping" {
				continue
			}
			if strings.HasPrefix(string(p), "resize:") {
				parts := strings.Split(string(p), ":")
				if len(parts) != 3 {
					continue
				}
				rows, err1 := strconv.Atoi(parts[1])
				cols, err2 := strconv.Atoi(parts[2])
				if err1 != nil || err2 != nil || rows <= 0 || cols <= 0 {
					continue
				}
				if err := sclient.Session.WindowChange(rows, cols); err != nil {
					log.Println(err)
					close(stopCh)
					return
				}
				continue
			}
			_, err = sclient.StdinPipe.Write(p)
			if err != nil {
				close(stopCh)
				return
			}
		}
	}()

	defer func() {
		ws.Close()
		sclient.Close()
		if err := recover(); err != nil {
			log.Println(err)
		}
	}()

	stopTimer := time.NewTimer(timeout)
	defer stopTimer.Stop()

	for {
		select {
		case <-stopCh:
			return
		case <-stopTimer.C:
			ws.WriteMessage(1, []byte(fmt.Sprintf("\033[33m%s\033[0m", closeTip)))
			return
		}
	}
}
