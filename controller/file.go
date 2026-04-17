package controller

import (
	"fmt"
	"io"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
	"webssh/core"

	"github.com/gin-gonic/gin"
	"github.com/pkg/sftp"
)

type File struct {
	Name       string
	Size       string
	ModifyTime string
	IsDir      bool
}

const (
	BYTE = 1 << (10 * iota)
	KILOBYTE
	MEGABYTE
	GIGABYTE
	TERABYTE
	PETABYTE
	EXABYTE
)

func Bytefmt(bytes uint64) string {
	unit := ""
	value := float64(bytes)
	switch {
	case bytes >= EXABYTE:
		unit = "E"
		value = value / EXABYTE
	case bytes >= PETABYTE:
		unit = "P"
		value = value / PETABYTE
	case bytes >= TERABYTE:
		unit = "T"
		value = value / TERABYTE
	case bytes >= GIGABYTE:
		unit = "G"
		value = value / GIGABYTE
	case bytes >= MEGABYTE:
		unit = "M"
		value = value / MEGABYTE
	case bytes >= KILOBYTE:
		unit = "K"
		value = value / KILOBYTE
	case bytes >= BYTE:
		unit = "B"
	case bytes == 0:
		return "0B"
	}
	result := strconv.FormatFloat(value, 'f', 2, 64)
	result = strings.TrimSuffix(result, ".00")
	return result + unit
}

type fileSplice []File

func (f fileSplice) Len() int           { return len(f) }
func (f fileSplice) Swap(i, j int)      { f[i], f[j] = f[j], f[i] }
func (f fileSplice) Less(i, j int) bool { return f[i].IsDir }

func UploadFile(c *gin.Context) *ResponseBody {
	responseBody := ResponseBody{Msg: "success"}
	defer TimeCost(time.Now(), &responseBody)
	id := c.PostForm("id")

	client, release, invalidate, err := resolveClient(c)
	if err != nil {
		if !c.Writer.Written() {
			responseBody.Msg = err.Error()
		}
		return &responseBody
	}
	defer release()

	sftpClient, err := sftp.NewClient(client)
	if err != nil {
		if IsDeadConnErr(err) {
			invalidate()
			AbortTokenInvalid(c, "session connection lost")
			return &responseBody
		}
		fmt.Println(err)
		responseBody.Msg = err.Error()
		return &responseBody
	}
	defer sftpClient.Close()

	file, header, err := c.Request.FormFile("file")
	if err != nil {
		responseBody.Msg = err.Error()
		return &responseBody
	}
	defer file.Close()
	path := strings.TrimSpace(c.DefaultPostForm("path", ""))
	if path == "" {
		path = detectHomeDir(sftpClient, client.User())
	}
	pathArr := []string{strings.TrimRight(path, "/")}
	if dir := c.DefaultPostForm("dir", ""); dir != "" {
		pathArr = append(pathArr, dir)
		if err := sftpClient.MkdirAll(strings.Join(pathArr, "/")); err != nil {
			responseBody.Msg = err.Error()
			return &responseBody
		}
	}
	pathArr = append(pathArr, header.Filename)
	if err := core.UploadToSftp(sftpClient, file, id, strings.Join(pathArr, "/")); err != nil {
		fmt.Println(err)
		responseBody.Msg = err.Error()
	}
	return &responseBody
}

func DownloadFile(c *gin.Context) *ResponseBody {
	responseBody := ResponseBody{Msg: "success"}
	defer TimeCost(time.Now(), &responseBody)
	path := strings.TrimSpace(c.DefaultQuery("path", ""))

	client, release, invalidate, err := resolveClient(c)
	if err != nil {
		if !c.Writer.Written() {
			responseBody.Msg = err.Error()
		}
		return &responseBody
	}
	defer release()

	sftpClient, err := sftp.NewClient(client)
	if err != nil {
		if IsDeadConnErr(err) {
			invalidate()
			AbortTokenInvalid(c, "session connection lost")
			return &responseBody
		}
		fmt.Println(err)
		responseBody.Msg = err.Error()
		return &responseBody
	}
	defer sftpClient.Close()

	if path == "" {
		path = detectHomeDir(sftpClient, client.User())
	}
	sftpFile, err := sftpClient.Open(path)
	if err != nil {
		fmt.Println(err)
		responseBody.Msg = err.Error()
		return &responseBody
	}
	defer sftpFile.Close()

	fileMeta := strings.Split(path, "/")
	name := fileMeta[len(fileMeta)-1]
	asciiName := strings.Map(func(r rune) rune {
		if r < 0x20 || r > 0x7e || r == '"' {
			return '_'
		}
		return r
	}, name)
	c.Header("Content-Type", "application/octet-stream")
	c.Header("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"; filename*=UTF-8''%s`, asciiName, url.PathEscape(name)))
	_, _ = io.Copy(c.Writer, sftpFile)
	return &responseBody
}

func UploadProgressWs(c *gin.Context) *ResponseBody {
	responseBody := ResponseBody{Msg: "success"}
	defer TimeCost(time.Now(), &responseBody)
	wsConn, err := upgrader.Upgrade(c.Writer, c.Request, nil)
	if err != nil {
		fmt.Println(err)
		responseBody.Msg = err.Error()
		return &responseBody
	}
	defer wsConn.Close()
	id := c.Query("id")

	const (
		pollInterval = 300 * time.Millisecond
		startTimeout = 30 * time.Second
	)
	deadline := time.Now().Add(startTimeout)
	var ready bool

	for {
		total, found := core.FindWriteCounterTotal(id)
		if found {
			ready = true
			if err := wsConn.WriteMessage(1, []byte(strconv.FormatInt(total, 10))); err != nil {
				return &responseBody
			}
		} else {
			if ready {
				// upload finished and counter was removed
				return &responseBody
			}
			if time.Now().After(deadline) {
				// id never appeared, give up instead of spinning forever
				return &responseBody
			}
		}
		time.Sleep(pollInterval)
	}
}

func FileList(c *gin.Context) *ResponseBody {
	responseBody := ResponseBody{Msg: "success"}
	defer TimeCost(time.Now(), &responseBody)
	path := c.DefaultQuery("path", "")

	client, release, invalidate, err := resolveClient(c)
	if err != nil {
		if !c.Writer.Written() {
			responseBody.Msg = err.Error()
		}
		return &responseBody
	}
	defer release()

	sftpClient, err := sftp.NewClient(client)
	if err != nil {
		if IsDeadConnErr(err) {
			invalidate()
			AbortTokenInvalid(c, "session connection lost")
			return &responseBody
		}
		fmt.Println(err)
		responseBody.Msg = err.Error()
		return &responseBody
	}
	defer sftpClient.Close()

	username := client.User()
	home := detectHomeDir(sftpClient, username)
	if path == "/" && home != "/" && username != "root" {
		path = home
	}
	if path == "" {
		if username == "root" {
			path = "/"
		} else {
			path = home
		}
	}
	files, err := sftpClient.ReadDir(path)
	if err != nil {
		if strings.Contains(err.Error(), "exist") {
			responseBody.Msg = fmt.Sprintf("Directory %s: no such file or directory", path)
		} else {
			responseBody.Msg = err.Error()
		}
		return &responseBody
	}
	var (
		fileList fileSplice
		fileSize string
	)
	for _, mFile := range files {
		if mFile.IsDir() {
			fileSize = strconv.FormatInt(mFile.Size(), 10)
		} else {
			fileSize = Bytefmt(uint64(mFile.Size()))
		}
		file := File{Name: mFile.Name(), IsDir: mFile.IsDir(), Size: fileSize, ModifyTime: mFile.ModTime().Format("2006-01-02 15:04:05")}
		fileList = append(fileList, file)
	}
	sort.Stable(fileList)
	responseBody.Data = gin.H{
		"list": fileList,
		"home": home,
	}
	return &responseBody
}

func detectHomeDir(sftpClient *sftp.Client, username string) string {
	if wd, err := sftpClient.Getwd(); err == nil && wd != "" {
		return wd
	}
	if username == "root" {
		return "/root"
	}
	potentialHome := fmt.Sprintf("/usr/home/%s", username)
	if _, err := sftpClient.Stat(potentialHome); err == nil {
		return potentialHome
	}
	potentialHome = fmt.Sprintf("/home/%s", username)
	if _, err := sftpClient.Stat(potentialHome); err == nil {
		return potentialHome
	}
	return "/home"
}
