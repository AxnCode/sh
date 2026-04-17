package controller

import (
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"time"
	"webssh/core"

	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
	"golang.org/x/crypto/ssh"
)

var upgrader = websocket.Upgrader{
	ReadBufferSize:  1024,
	WriteBufferSize: 1024,
	CheckOrigin: func(r *http.Request) bool {
		return true
	},
}

type ResponseBody struct {
	Duration string
	Data     interface{}
	Msg      string
}

func TimeCost(start time.Time, body *ResponseBody) {
	body.Duration = time.Since(start).String()
}

// resolveClient returns an *ssh.Client for the request, plus a release function
// that the caller MUST invoke, plus an invalidate function the caller SHOULD
// invoke if it detects the underlying connection is dead (invalidate evicts the
// session from the pool so the token can no longer be reused).
//
// Priority:
//   1. ?token=  (or form token=) → pooled session
//   2. ?sshInfo= / form sshInfo (DEPRECATED) → ephemeral client
//
// If a token is supplied but not found, this function writes a 401 response
// and returns ErrSessionNotFound. Callers should check c.Writer.Written().
func resolveClient(c *gin.Context) (*ssh.Client, func(), func(), error) {
	token := c.Query("token")
	if token == "" {
		token = c.PostForm("token")
	}
	if token != "" {
		client, release, err := core.GetSession(token)
		if err != nil {
			AbortTokenInvalid(c, err.Error())
			return nil, nil, nil, err
		}
		invalidate := func() { core.DeleteSession(token) }
		return client, release, invalidate, nil
	}
	sshInfo := c.Query("sshInfo")
	if sshInfo == "" {
		sshInfo = c.PostForm("sshInfo")
	}
	if sshInfo == "" {
		return nil, nil, nil, errors.New("missing token or sshInfo")
	}
	log.Printf("[deprecated] %s %s used legacy sshInfo — switch to POST /session + token", c.Request.Method, c.Request.URL.Path)
	sclient, err := core.DecodedMsgToSSHClient(sshInfo)
	if err != nil {
		return nil, nil, nil, err
	}
	if err := sclient.GenerateClient(); err != nil {
		return nil, nil, nil, err
	}
	client := sclient.Client
	closeFn := func() {
		if client != nil {
			_ = client.Close()
		}
	}
	// For legacy path, release == invalidate (ephemeral client has no pool entry).
	return client, closeFn, closeFn, nil
}

// AbortTokenInvalid writes a 401 JSON response and marks the context aborted.
func AbortTokenInvalid(c *gin.Context, msg string) {
	if msg == "" {
		msg = "session token expired or invalid"
	}
	c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"msg": msg})
}

// IsDeadConnErr heuristically detects errors caused by the underlying SSH
// transport being gone (remote sshd restarted, network RST, etc.). Callers use
// this to decide whether to invalidate the pooled session and return 401.
func IsDeadConnErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
		return true
	}
	s := err.Error()
	return strings.Contains(s, "use of closed network connection") ||
		strings.Contains(s, "broken pipe") ||
		strings.Contains(s, "connection reset") ||
		strings.Contains(s, "EOF") ||
		strings.Contains(s, "client closed") ||
		strings.Contains(s, "ssh: disconnect")
}

// CheckSSH (DEPRECATED — use POST /session) performs a dry-run SSH dial.
// Accepts sshInfo via POST body (JSON or form) or legacy GET query.
func CheckSSH(c *gin.Context) *ResponseBody {
	responseBody := ResponseBody{Msg: "success"}
	defer TimeCost(time.Now(), &responseBody)
	log.Printf("[deprecated] %s /check — please switch to POST /session", c.Request.Method)

	var sshInfo string
	if c.Request.Method == http.MethodPost {
		var body struct {
			SSHInfo string `json:"sshInfo"`
		}
		if err := c.ShouldBindJSON(&body); err == nil {
			sshInfo = body.SSHInfo
		}
		if sshInfo == "" {
			sshInfo = c.PostForm("sshInfo")
		}
	}
	if sshInfo == "" {
		sshInfo = c.Query("sshInfo")
	}

	sshClient, err := core.DecodedMsgToSSHClient(sshInfo)
	if err != nil {
		fmt.Println(err)
		responseBody.Msg = err.Error()
		return &responseBody
	}
	err = sshClient.GenerateClient()
	defer sshClient.Close()
	if err != nil {
		fmt.Println(err)
		responseBody.Msg = err.Error()
	}
	return &responseBody
}
