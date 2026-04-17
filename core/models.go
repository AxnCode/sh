package core

import (
	"github.com/gorilla/websocket"
	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
	"io"
	"log"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

var (
	WcList []*WriteCounter
	wcMu   sync.Mutex
)

type WriteCounter struct {
	Total atomic.Int64
	Id    string
}

func (wc *WriteCounter) Write(p []byte) (int, error) {
	n := len(p)
	wc.Total.Add(int64(n))
	return n, nil
}

func AddWriteCounter(wc *WriteCounter) {
	wcMu.Lock()
	WcList = append(WcList, wc)
	wcMu.Unlock()
}

func RemoveWriteCounter(id string) {
	wcMu.Lock()
	defer wcMu.Unlock()
	for i, v := range WcList {
		if v.Id == id {
			WcList = append(WcList[:i], WcList[i+1:]...)
			return
		}
	}
}

func FindWriteCounterTotal(id string) (int64, bool) {
	wcMu.Lock()
	defer wcMu.Unlock()
	for _, v := range WcList {
		if v.Id == id {
			return v.Total.Load(), true
		}
	}
	return 0, false
}

type wsOutput struct {
	ws *websocket.Conn
}

func (w *wsOutput) Write(p []byte) (int, error) {
	if !utf8.Valid(p) {
		bufStr := string(p)
		buf := make([]rune, 0, len(bufStr))
		for _, r := range bufStr {
			if r == utf8.RuneError {
				buf = append(buf, []rune("@")...)
			} else {
				buf = append(buf, r)
			}
		}
		p = []byte(string(buf))
	}
	_ = w.ws.SetWriteDeadline(time.Now().Add(15 * time.Second))
	err := w.ws.WriteMessage(websocket.TextMessage, p)
	return len(p), err
}

type SSHClient struct {
	Username   string `json:"username"`
	Password   string `json:"password"`
	Hostname   string `json:"hostname"`
	Port       int    `json:"port"`
	LoginType  int    `json:"logintype"`
	PrivateKey string `json:"privateKey"`
	Passphrase string `json:"passphrase"`
	ProxyHost  string `json:"proxyHost"`
	ProxyPort  int    `json:"proxyPort"`
	ProxyUser  string `json:"proxyUser"`
	ProxyPass  string `json:"proxyPass"`
	Client     *ssh.Client
	Sftp       *sftp.Client
	StdinPipe  io.WriteCloser
	Session    *ssh.Session
}

func NewSSHClient() SSHClient {
	client := SSHClient{}
	client.Port = 22
	return client
}

func (sclient *SSHClient) Close() {
	defer func() {
		if err := recover(); err != nil {
			log.Println("SSHClient Close recover from panic: ", err)
		}
	}()
	if sclient.StdinPipe != nil {
		sclient.StdinPipe.Close()
		sclient.StdinPipe = nil
	}
	if sclient.Session != nil {
		sclient.Session.Close()
		sclient.Session = nil
	}
	if sclient.Sftp != nil {
		sclient.Sftp.Close()
		sclient.Sftp = nil
	}
	if sclient.Client != nil {
		sclient.Client.Close()
		sclient.Client = nil
	}
}
