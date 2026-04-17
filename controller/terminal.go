package controller

import (
	"fmt"
	"log"
	"strconv"
	"time"
	"webssh/core"

	"github.com/gin-gonic/gin"
	"golang.org/x/crypto/ssh"
)

func TermWs(c *gin.Context, timeout time.Duration) *ResponseBody {
	responseBody := ResponseBody{Msg: "success"}
	defer TimeCost(time.Now(), &responseBody)

	cols := c.DefaultQuery("cols", "150")
	rows := c.DefaultQuery("rows", "35")
	closeTip := c.DefaultQuery("closeTip", "Connection timed out!")
	col, _ := strconv.Atoi(cols)
	row, _ := strconv.Atoi(rows)

	wsConn, err := upgrader.Upgrade(c.Writer, c.Request, nil)
	if err != nil {
		fmt.Println("ws upgrade error:", err)
		responseBody.Msg = err.Error()
		return &responseBody
	}

	var (
		sshClient  *ssh.Client
		release    func()
		invalidate func()
	)

	token := c.Query("token")
	if token != "" {
		sshClient, release, err = core.GetSession(token)
		if err != nil {
			wsConn.WriteMessage(1, []byte("\033[31m"+err.Error()+"\033[0m"))
			wsConn.Close()
			fmt.Println("term token error:", err)
			responseBody.Msg = err.Error()
			return &responseBody
		}
		invalidate = func() { core.DeleteSession(token) }
	} else {
		// Legacy: first WS frame carries the base64(JSON) sshInfo.
		log.Printf("[deprecated] /term without ?token= — legacy first-frame sshInfo, please migrate")
		_, initMsg, rerr := wsConn.ReadMessage()
		if rerr != nil {
			fmt.Println("read init message error:", rerr)
			wsConn.Close()
			responseBody.Msg = rerr.Error()
			return &responseBody
		}
		legacy, derr := core.DecodedMsgToSSHClient(string(initMsg))
		if derr != nil {
			wsConn.WriteMessage(1, []byte("\033[31mSSH info parse error: "+derr.Error()+"\033[0m"))
			wsConn.Close()
			fmt.Println("parse sshInfo error:", derr)
			responseBody.Msg = derr.Error()
			return &responseBody
		}
		if gerr := legacy.GenerateClient(); gerr != nil {
			wsConn.WriteMessage(1, []byte("\033[31m"+gerr.Error()+"\033[0m"))
			wsConn.Close()
			fmt.Println("ssh connect error:", gerr)
			responseBody.Msg = gerr.Error()
			return &responseBody
		}
		sshClient = legacy.Client
		closeFn := func() {
			if sshClient != nil {
				_ = sshClient.Close()
			}
		}
		release = closeFn
		invalidate = closeFn
	}

	ts, err := core.NewTerminalSession(sshClient, wsConn, row, col)
	if err != nil {
		if IsDeadConnErr(err) {
			invalidate()
		}
		wsConn.WriteMessage(1, []byte("\033[31m"+err.Error()+"\033[0m"))
		wsConn.Close()
		release()
		fmt.Println("init terminal error:", err)
		responseBody.Msg = err.Error()
		return &responseBody
	}
	defer release()
	ts.Run(wsConn, timeout, closeTip)
	return &responseBody
}
