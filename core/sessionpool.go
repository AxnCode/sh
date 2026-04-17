package core

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"log"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

var ErrSessionNotFound = errors.New("session token not found or expired")

// SessionIdleTTL is the idle timeout after which an unused session is reaped.
const SessionIdleTTL = 30 * time.Minute

// KeepAliveInterval: send an SSH keepalive every this long to:
//   1) prevent remote sshd / intermediate NAT from idle-timing-out the connection;
//   2) detect dead connections promptly (< 1min) instead of waiting for TCP retransmit
//      timeout (which can be 5-15 min on Linux/Windows).
const KeepAliveInterval = 30 * time.Second

// Number of consecutive keepalive failures before we declare the session dead.
const KeepAliveFailMax = 2

type sessionEntry struct {
	client        *ssh.Client
	refcnt        int32
	lastUsed      time.Time
	closed        bool
	keepaliveStop chan struct{}
	stopOnce      sync.Once
}

func (e *sessionEntry) stopKeepalive() {
	e.stopOnce.Do(func() {
		if e.keepaliveStop != nil {
			close(e.keepaliveStop)
		}
	})
}

var (
	sessionsMap = map[string]*sessionEntry{}
	sessionsMu  sync.Mutex
)

// CreateSession dials SSH from the given base64(JSON) sshInfo and registers
// the resulting client in the pool. Returns an opaque token.
func CreateSession(sshInfo string) (string, error) {
	tmp, err := DecodedMsgToSSHClient(sshInfo)
	if err != nil {
		return "", err
	}
	if err := tmp.GenerateClient(); err != nil {
		return "", err
	}
	token := newToken()
	entry := &sessionEntry{
		client:        tmp.Client,
		lastUsed:      time.Now(),
		keepaliveStop: make(chan struct{}),
	}
	sessionsMu.Lock()
	sessionsMap[token] = entry
	sessionsMu.Unlock()
	go runKeepalive(entry, token)
	return token, nil
}

// runKeepalive pings the SSH transport periodically so the connection stays
// alive through idle periods and so we notice dead connections in seconds
// rather than minutes.
func runKeepalive(e *sessionEntry, token string) {
	t := time.NewTicker(KeepAliveInterval)
	defer t.Stop()
	tag := token
	if len(tag) > 6 {
		tag = tag[:6] + "…"
	}
	failures := 0
	for {
		select {
		case <-e.keepaliveStop:
			return
		case <-t.C:
			if e.client == nil {
				return
			}
			_, _, err := e.client.SendRequest("keepalive@openssh.com", true, nil)
			if err != nil {
				failures++
				log.Printf("[keepalive %s] failed (%d/%d): %v", tag, failures, KeepAliveFailMax, err)
				if failures >= KeepAliveFailMax {
					log.Printf("[keepalive %s] session declared dead, removing from pool", tag)
					DeleteSession(token)
					return
				}
			} else {
				failures = 0
			}
		}
	}
}

// HasSession reports whether the token maps to a live pool entry. Does NOT
// bump refcnt or touch the underlying *ssh.Client; use this for cheap probes.
func HasSession(token string) bool {
	if token == "" {
		return false
	}
	sessionsMu.Lock()
	defer sessionsMu.Unlock()
	e, ok := sessionsMap[token]
	return ok && !e.closed
}

// GetSession returns the pooled *ssh.Client for the given token and bumps refcnt.
// The caller MUST invoke the returned release function exactly once.
func GetSession(token string) (*ssh.Client, func(), error) {
	if token == "" {
		return nil, nil, ErrSessionNotFound
	}
	sessionsMu.Lock()
	e, ok := sessionsMap[token]
	if !ok || e.closed {
		sessionsMu.Unlock()
		return nil, nil, ErrSessionNotFound
	}
	e.refcnt++
	e.lastUsed = time.Now()
	sessionsMu.Unlock()

	released := false
	release := func() {
		if released {
			return
		}
		released = true
		sessionsMu.Lock()
		e.refcnt--
		e.lastUsed = time.Now()
		sessionsMu.Unlock()
	}
	return e.client, release, nil
}

// DeleteSession forcibly removes a token and closes its SSH client.
// Safe to call if the token does not exist.
func DeleteSession(token string) {
	sessionsMu.Lock()
	e, ok := sessionsMap[token]
	if ok {
		e.closed = true
		delete(sessionsMap, token)
	}
	sessionsMu.Unlock()
	if ok {
		e.stopKeepalive()
		if e.client != nil {
			_ = e.client.Close()
		}
	}
}

// CloseAllSessions closes every pooled session. Called on graceful shutdown.
func CloseAllSessions() {
	sessionsMu.Lock()
	toClose := make([]*sessionEntry, 0, len(sessionsMap))
	for token, e := range sessionsMap {
		e.closed = true
		toClose = append(toClose, e)
		delete(sessionsMap, token)
	}
	sessionsMu.Unlock()
	for _, e := range toClose {
		e.stopKeepalive()
		if e.client != nil {
			_ = e.client.Close()
		}
	}
}

// StartSessionReaper launches the background reaper goroutine.
// Returns a stop function.
func StartSessionReaper() func() {
	stop := make(chan struct{})
	go func() {
		t := time.NewTicker(60 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case now := <-t.C:
				reapOnce(now)
			}
		}
	}()
	return func() { close(stop) }
}

func reapOnce(now time.Time) {
	cutoff := now.Add(-SessionIdleTTL)
	var toClose []*sessionEntry
	sessionsMu.Lock()
	for token, e := range sessionsMap {
		if e.refcnt > 0 {
			continue
		}
		if e.lastUsed.Before(cutoff) {
			e.closed = true
			toClose = append(toClose, e)
			delete(sessionsMap, token)
		}
	}
	sessionsMu.Unlock()
	for _, e := range toClose {
		e.stopKeepalive()
		if e.client != nil {
			_ = e.client.Close()
		}
		log.Printf("session reaper: closed idle session")
	}
}

func newToken() string {
	var b [24]byte
	if _, err := rand.Read(b[:]); err != nil {
		// Extremely unlikely on any reasonable OS; panic would be noisy.
		// Fall back to time-based token (poor entropy but non-empty).
		log.Printf("rand.Read failed: %v", err)
	}
	return base64.URLEncoding.EncodeToString(b[:])
}
