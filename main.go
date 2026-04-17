package main

import (
	"embed"
	"flag"
	"fmt"
	"io/fs"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"webssh/controller"
	"webssh/core"

	"github.com/gin-contrib/gzip"
	"github.com/gin-gonic/gin"
)

//go:embed public/*
var f embed.FS

var (
	port            = flag.Int("p", 8008, "服务运行端口")
	v               = flag.Bool("v", false, "显示版本号")
	authInfo        = flag.String("a", "", "开启账号密码登录验证, '-a user:pass'的格式传参")
	knownHostsFlag  = flag.String("k", "", "SSH known_hosts 文件路径（默认 $HOME/.webssh/known_hosts）")
	insecureHostKey = flag.Bool("insecure-host-key", false, "跳过 SSH 主机指纹校验（不安全，仅测试用）")
	devMode         = flag.Bool("dev", false, "开发模式：从磁盘读 public/ 而非 embed（前端改动刷新即生效）")
	timeout         int
	savePass        bool
	version         = "1.0.0"
	username        string
	password        string
)

func init() {
	flag.IntVar(&timeout, "t", 120, "ssh连接超时时间(min)")
	flag.BoolVar(&savePass, "s", true, "保存ssh密码")
	if envVal, ok := os.LookupEnv("savePass"); ok {
		if b, err := strconv.ParseBool(envVal); err == nil {
			savePass = b
		} else {
			log.Printf("warning: invalid savePass env %q: %v (ignored)", envVal, err)
		}
	}
	if envVal, ok := os.LookupEnv("authInfo"); ok {
		*authInfo = envVal
	}
	if envVal, ok := os.LookupEnv("PORT"); ok {
		if b, err := strconv.Atoi(envVal); err == nil {
			*port = b
		} else {
			log.Printf("warning: invalid PORT env %q: %v (ignored)", envVal, err)
		}
	} else if envVal, ok := os.LookupEnv("port"); ok {
		if b, err := strconv.Atoi(envVal); err == nil {
			*port = b
		} else {
			log.Printf("warning: invalid port env %q: %v (ignored)", envVal, err)
		}
	}
	flag.Parse()
	if *v {
		fmt.Printf("Version: %s\n", version)
		os.Exit(0)
	}
	if *authInfo != "" {
		accountInfo := strings.Split(*authInfo, ":")
		if len(accountInfo) != 2 || accountInfo[0] == "" || accountInfo[1] == "" {
			fmt.Println("请按'user:pass'的格式来传参或设置环境变量, 且账号密码都不能为空!")
			os.Exit(0)
		}
		username, password = accountInfo[0], accountInfo[1]
	}

	khPath := *knownHostsFlag
	if khPath == "" {
		if home, err := os.UserHomeDir(); err == nil {
			khPath = filepath.Join(home, ".webssh", "known_hosts")
		} else {
			khPath = "./known_hosts"
		}
	}
	core.KnownHostsPath = khPath
	core.InsecureHostKey = *insecureHostKey
	if *insecureHostKey {
		fmt.Println("⚠️  -insecure-host-key 已开启，不校验 SSH 主机指纹（仅测试用途）")
	} else {
		fmt.Printf("🔐 SSH known_hosts: %s\n", khPath)
	}
}

func main() {
	gin.SetMode(gin.ReleaseMode)
	server := gin.New()
	server.Use(gin.Recovery())
	server.SetTrustedProxies(nil)
	server.Use(gzip.Gzip(gzip.DefaultCompression))

	// Global BasicAuth for all non-static routes (when authInfo is set).
	server.Use(func(c *gin.Context) {
		if *authInfo == "" {
			c.Next()
			return
		}
		if strings.HasPrefix(c.Request.URL.Path, "/static/") {
			c.Next()
			return
		}
		user, pass, hasAuth := c.Request.BasicAuth()
		if !hasAuth || user != username || pass != password {
			c.Header("WWW-Authenticate", `Basic realm="Restricted"`)
			c.AbortWithStatus(http.StatusUnauthorized)
			return
		}
		c.Next()
	})

	stopReaper := core.StartSessionReaper()
	defer stopReaper()
	defer core.CloseAllSessions()

	// New: issue a session token from an sshInfo blob.
	server.POST("/session", func(c *gin.Context) {
		var req struct {
			SSHInfo string `json:"sshInfo"`
		}
		if err := c.ShouldBindJSON(&req); err != nil || req.SSHInfo == "" {
			c.JSON(http.StatusBadRequest, gin.H{"msg": "sshInfo required"})
			return
		}
		token, err := core.CreateSession(req.SSHInfo)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"msg": err.Error()})
			return
		}
		c.JSON(http.StatusOK, gin.H{
			"token":    token,
			"savePass": savePass,
		})
	})
	server.DELETE("/session", func(c *gin.Context) {
		core.DeleteSession(c.Query("token"))
		c.Status(http.StatusNoContent)
	})
	// Lightweight liveness probe: 204 if token is in pool, 401 otherwise.
	// Used by frontend refresh-recovery to skip dead tokens without SSH round-trip.
	server.GET("/session/ping", func(c *gin.Context) {
		if core.HasSession(c.Query("token")) {
			c.Status(http.StatusNoContent)
		} else {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"msg": "session not found"})
		}
	})

	server.GET("/term", func(c *gin.Context) {
		controller.TermWs(c, time.Duration(timeout)*time.Minute)
	})
	// /check is DEPRECATED — prefer POST /session. Accept both POST (body) and GET (legacy).
	checkHandler := func(c *gin.Context) {
		responseBody := controller.CheckSSH(c)
		responseBody.Data = map[string]interface{}{
			"savePass": savePass,
		}
		c.JSON(200, responseBody)
	}
	server.POST("/check", checkHandler)
	server.GET("/check", checkHandler)
	// jsonIfNotWritten emits the ResponseBody as JSON 200 unless the handler
	// already wrote a response (e.g. 401 on dead session).
	jsonIfNotWritten := func(c *gin.Context, body *controller.ResponseBody) {
		if !c.Writer.Written() {
			c.JSON(200, body)
		}
	}
	server.GET("/sysinfo", func(c *gin.Context) {
		jsonIfNotWritten(c, controller.SysInfo(c))
	})
	file := server.Group("/file")
	{
		file.GET("/list", func(c *gin.Context) {
			jsonIfNotWritten(c, controller.FileList(c))
		})
		file.GET("/download", func(c *gin.Context) {
			controller.DownloadFile(c)
		})
		file.POST("/upload", func(c *gin.Context) {
			jsonIfNotWritten(c, controller.UploadFile(c))
		})
		file.GET("/progress", func(c *gin.Context) {
			controller.UploadProgressWs(c)
		})
	}

	var (
		staticRoot    http.FileSystem
		readIndexHTML func() ([]byte, error)
	)
	if *devMode {
		staticRoot = http.Dir("public/static")
		readIndexHTML = func() ([]byte, error) { return os.ReadFile("public/index.html") }
		fmt.Println("📁 dev mode: serving public/ from disk (前端改动刷新即生效)")
	} else {
		sub, _ := fs.Sub(f, "public/static")
		staticRoot = http.FS(sub)
		readIndexHTML = func() ([]byte, error) { return f.ReadFile("public/index.html") }
	}
	server.StaticFS("/static", staticRoot)

	server.NoRoute(func(c *gin.Context) {
		indexHTML, err := readIndexHTML()
		if err != nil {
			c.String(http.StatusInternalServerError, "index.html not found")
			return
		}
		c.Data(http.StatusOK, "text/html; charset=utf-8", indexHTML)
	})

	fmt.Printf("🚀 WebSSH server starting on port %d\n", *port)
	fmt.Printf("🌐 Open http://localhost:%d in your browser\n", *port)
	if err := server.Run(fmt.Sprintf(":%d", *port)); err != nil {
		fmt.Printf("server exited: %v\n", err)
	}
}
