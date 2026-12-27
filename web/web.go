package web

import (
	"context"
	"crypto/tls"
	"embed"
	"errors"
	"fmt"
	"github.com/gin-contrib/gzip"
	"github.com/gin-gonic/gin"
	"io/fs"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"
	"trojan/core"
	"trojan/trojan"
	"trojan/web/controller"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"
)

//go:embed templates/*
var f embed.FS

func userRouter(router *gin.RouterGroup) {
	user := router.Group("/trojan/user")
	{
		user.GET("", func(c *gin.Context) {
			requestUser := RequestUsername(c)
			c.JSON(200, controller.UserList(requestUser))
		})
		user.GET("/page", func(c *gin.Context) {
			curPageStr := c.DefaultQuery("curPage", "1")
			pageSizeStr := c.DefaultQuery("pageSize", "10")
			curPage, _ := strconv.Atoi(curPageStr)
			pageSize, _ := strconv.Atoi(pageSizeStr)
			c.JSON(200, controller.PageUserList(curPage, pageSize))
		})
		user.POST("", func(c *gin.Context) {
			username := c.PostForm("username")
			password := c.PostForm("password")
			c.JSON(200, controller.CreateUser(username, password))
		})
		user.POST("/update", func(c *gin.Context) {
			sid := c.PostForm("id")
			username := c.PostForm("username")
			password := c.PostForm("password")
			id, _ := strconv.Atoi(sid)
			c.JSON(200, controller.UpdateUser(uint(id), username, password))
		})
		user.POST("/expire", func(c *gin.Context) {
			sid := c.PostForm("id")
			sDays := c.PostForm("useDays")
			id, _ := strconv.Atoi(sid)
			useDays, _ := strconv.Atoi(sDays)
			c.JSON(200, controller.SetExpire(uint(id), uint(useDays)))
		})
		user.DELETE("/expire", func(c *gin.Context) {
			sid := c.Query("id")
			id, _ := strconv.Atoi(sid)
			c.JSON(200, controller.CancelExpire(uint(id)))
		})
		user.DELETE("", func(c *gin.Context) {
			stringId := c.Query("id")
			id, _ := strconv.Atoi(stringId)
			c.JSON(200, controller.DelUser(uint(id), RequestUsername(c)))
		})
	}
}

func trojanRouter(router *gin.RouterGroup) {
	router.POST("/trojan/start", func(c *gin.Context) {
		c.JSON(200, controller.Start())
	})
	router.POST("/trojan/stop", func(c *gin.Context) {
		c.JSON(200, controller.Stop())
	})
	router.POST("/trojan/restart", func(c *gin.Context) {
		c.JSON(200, controller.Restart())
	})
	router.GET("/trojan/loglevel", func(c *gin.Context) {
		c.JSON(200, controller.GetLogLevel())
	})
	router.GET("/trojan/h2", func(c *gin.Context) {
		c.JSON(200, controller.H2Profile())
	})
	router.GET("/trojan/export", func(c *gin.Context) {
		result := controller.ExportCsv(c)
		if result != nil {
			c.JSON(200, result)
		}
	})
	router.POST("/trojan/import", func(c *gin.Context) {
		c.JSON(200, controller.ImportCsv(c))
	})
	router.POST("/trojan/update", func(c *gin.Context) {
		c.JSON(200, controller.Update())
	})
	router.POST("/trojan/switch", func(c *gin.Context) {
		tType := c.DefaultPostForm("type", "trojan")
		c.JSON(200, controller.SetTrojanType(tType))
	})
	router.GET("/trojan/link-mode", func(c *gin.Context) {
		c.JSON(200, controller.LinkModeInfo())
	})
	router.POST("/trojan/link-mode", func(c *gin.Context) {
		c.JSON(200, controller.SetLinkMode(c.PostForm("mode")))
	})
	router.GET("/trojan/mitm/flows", func(c *gin.Context) {
		limit, _ := strconv.Atoi(c.DefaultQuery("limit", "200"))
		c.JSON(200, controller.MitmFlowsList(limit, c.Query("host")))
	})
	router.GET("/trojan/mitm/flows/detail", func(c *gin.Context) {
		c.JSON(200, controller.MitmFlowDetail(c.Query("id")))
	})
	router.POST("/trojan/loglevel", func(c *gin.Context) {
		slevel := c.DefaultPostForm("level", "1")
		level, _ := strconv.Atoi(slevel)
		c.JSON(200, controller.SetLogLevel(level))
	})
	router.POST("/trojan/h2/apply", func(c *gin.Context) {
		c.JSON(200, controller.ApplyH2Profile())
	})
	router.POST("/trojan/domain", func(c *gin.Context) {
		c.JSON(200, controller.SetDomain(c.PostForm("domain")))
	})
	router.GET("/trojan/log", func(c *gin.Context) {
		controller.Log(c)
	})
}

func dataRouter(router *gin.RouterGroup) {
	data := router.Group("/trojan/data")
	{
		data.POST("", func(c *gin.Context) {
			sID := c.PostForm("id")
			sQuota := c.PostForm("quota")
			id, _ := strconv.Atoi(sID)
			quota, _ := strconv.Atoi(sQuota)
			c.JSON(200, controller.SetData(uint(id), quota))
		})
		data.DELETE("", func(c *gin.Context) {
			sID := c.Query("id")
			id, _ := strconv.Atoi(sID)
			c.JSON(200, controller.CleanData(uint(id)))
		})
		data.POST("/resetDay", func(c *gin.Context) {
			dayStr := c.DefaultPostForm("day", "1")
			day, _ := strconv.Atoi(dayStr)
			c.JSON(200, controller.UpdateResetDay(uint(day)))
		})
		data.GET("/resetDay", func(c *gin.Context) {
			c.JSON(200, controller.GetResetDay())
		})
	}
}

func accessHistoryRouter(router *gin.RouterGroup) {
	history := router.Group("/trojan/access-history")
	{
		history.GET("", func(c *gin.Context) {
			page, _ := strconv.Atoi(c.DefaultQuery("page", "1"))
			pageSize, _ := strconv.Atoi(c.DefaultQuery("pageSize", "50"))
			c.JSON(200, controller.AccessHistoryList(
				c.Query("startDate"),
				c.Query("endDate"),
				c.Query("userHash"),
				c.Query("targetHost"),
				c.Query("detailUserHash"),
				c.Query("sortBy"),
				c.Query("sortDir"),
				page,
				pageSize,
			))
		})
		history.GET("/status", func(c *gin.Context) {
			c.JSON(200, controller.AccessHistoryStatus())
		})
		history.POST("/collect", func(c *gin.Context) {
			c.JSON(200, controller.AccessHistoryCollect())
		})
	}
}

func commonRouter(router *gin.RouterGroup) {
	common := router.Group("/common")
	{
		common.GET("/ops", func(c *gin.Context) {
			c.JSON(200, controller.OpsOverview(c.DefaultQuery("range", "24h")))
		})
		common.GET("/version", func(c *gin.Context) {
			c.JSON(200, controller.Version())
		})
		common.GET("/serverInfo", func(c *gin.Context) {
			c.JSON(200, controller.ServerInfo())
		})
		common.GET("/overview", func(c *gin.Context) {
			c.JSON(200, controller.DashboardOverview(c.Query("refresh") == "1"))
		})
		common.GET("/activeUsers", func(c *gin.Context) {
			c.JSON(200, controller.ActiveUsers())
		})
		common.GET("/processMetrics", func(c *gin.Context) {
			c.JSON(200, controller.ProcessMetrics())
		})
		common.GET("/certInfo", func(c *gin.Context) {
			c.JSON(200, controller.CertInfo())
		})
		common.GET("/qrcode", controller.QRCode)
		common.POST("/qrcode", controller.QRCode)
		common.POST("/cert/renew", func(c *gin.Context) {
			c.JSON(200, controller.RenewCert())
		})
		common.GET("/clashRules", func(c *gin.Context) {
			c.JSON(200, controller.GetClashRules())
		})
		common.POST("/clashRules", func(c *gin.Context) {
			rules := c.PostForm("rules")
			c.JSON(200, controller.SetClashRules(rules))
		})
		common.DELETE("/clashRules", func(c *gin.Context) {
			c.JSON(200, controller.ResetClashRules())
		})
		common.POST("/loginInfo", func(c *gin.Context) {
			c.JSON(200, controller.SetLoginInfo(c.PostForm("title")))
		})
	}
}

func portalRouter(router *gin.RouterGroup) {
	portal := router.Group("/portal")
	portal.Use(PortalOnly())
	portal.GET("/me/summary", func(c *gin.Context) {
		c.JSON(200, controller.PortalOverview(PortalUserID(c)))
	})
}

func staticRouter(router *gin.Engine) {
	router.Use(func(c *gin.Context) {
		if c.Request.URL.Path == "/" || c.Request.URL.Path == "/portal" || strings.HasPrefix(c.Request.URL.Path, "/static/") {
			c.Header("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0")
			c.Header("Pragma", "no-cache")
			c.Header("Expires", "0")
		}
		c.Next()
	})

	staticFs, _ := fs.Sub(f, "templates/static")
	router.StaticFS("/static", http.FS(staticFs))

	router.GET("/", func(c *gin.Context) {
		indexHTML, _ := f.ReadFile("templates/" + "index.html")
		c.Data(http.StatusOK, "text/html; charset=utf-8", indexHTML)
	})
	router.GET("/portal", func(c *gin.Context) {
		portalHTML, _ := f.ReadFile("templates/" + "portal.html")
		c.Data(http.StatusOK, "text/html; charset=utf-8", portalHTML)
	})
}

func noTokenRouter(router *gin.Engine) {
	router.GET("/trojan/user/subscribe", func(c *gin.Context) {
		controller.ClashSubInfo(c)
	})
}

func newRouter(timeout int, isSSL bool) *gin.Engine {
	router := gin.New()
	router.Use(requestLogger(), requestRecovery(), func(c *gin.Context) { c.Header("Cache-Control", "no-store"); c.Next() })
	router.SetTrustedProxies(nil)
	router.Use(gzip.Gzip(gzip.DefaultCompression))
	staticRouter(router)
	noTokenRouter(router)
	auth := Auth(router, timeout, isSSL)
	protected := router.Group("")
	protected.Use(func(c *gin.Context) { c.Header("Cache-Control", "no-store"); c.Next() }, auth.MiddlewareFunc())
	portalRouter(protected)
	admin := protected.Group("")
	admin.Use(AdminOnly())
	trojanRouter(admin)
	userRouter(admin)
	dataRouter(admin)
	accessHistoryRouter(admin)
	commonRouter(admin)
	return router
}

// Start returns listener/configuration failures to Cobra instead of exiting successfully.
func Start(host string, port, timeout int, isSSL bool) error {
	config, err := core.GetConfig()
	if err != nil {
		return err
	}
	if _, _, err := trojan.GetDomainAndPort(); err != nil {
		return err
	}
	router := newRouter(timeout, isSSL)
	address := net.JoinHostPort(host, strconv.Itoa(port))
	h2Address := ""
	requiredH2 := false
	if !isSSL && port == 80 {
		h2Address = "127.0.0.1:81"
		for _, alpn := range config.SSl.Alpn {
			if alpn == "h2" && config.SSl.AlpnPortOverride["h2"] == 81 {
				requiredH2 = true
			}
		}
	}
	var tlsConfig *tls.Config
	if isSSL {
		pair, err := tls.LoadX509KeyPair(config.SSl.Cert, config.SSl.Key)
		if err != nil {
			return fmt.Errorf("load Web TLS certificate: %w", err)
		}
		tlsConfig = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{pair}}
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	return serveWeb(ctx, router, address, h2Address, requiredH2, tlsConfig, func() {
		controller.ScheduleTask()
		controller.AccessHistoryScheduleTask()
		controller.CollectTask()
		controller.StartOpsMonitor()
	})
}

type webServerEvent struct {
	name     string
	err      error
	required bool
}

// Binding is completed before any scheduled job starts. Addresses are injectable for isolated tests.
func serveWeb(ctx context.Context, handler http.Handler, address, h2Address string, requiredH2 bool, tlsConfig *tls.Config, startTasks func()) error {
	mainListener, err := net.Listen("tcp", address)
	if err != nil {
		return fmt.Errorf("bind Web listener: %w", err)
	}
	defer mainListener.Close()
	var h2Listener net.Listener
	if h2Address != "" {
		h2Listener, err = net.Listen("tcp", h2Address)
		if err != nil && requiredH2 {
			return fmt.Errorf("bind required h2c listener: %w", err)
		}
		if err != nil {
			fmt.Println("optional h2c listener unavailable:", err)
		}
	}
	mainServer := &http.Server{Handler: handler, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 60 * time.Second, TLSConfig: tlsConfig}
	var h2Server *http.Server
	if h2Listener != nil {
		defer h2Listener.Close()
		h2Server = &http.Server{Handler: h2c.NewHandler(handler, &http2.Server{}), ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 60 * time.Second}
	}
	events := make(chan webServerEvent, 2)
	go func() {
		var serveErr error
		if tlsConfig != nil {
			serveErr = mainServer.ServeTLS(mainListener, "", "")
		} else {
			serveErr = mainServer.Serve(mainListener)
		}
		events <- webServerEvent{"main", serveErr, true}
	}()
	if h2Server != nil {
		go func() { events <- webServerEvent{"h2c", h2Server.Serve(h2Listener), requiredH2} }()
	}
	if startTasks != nil {
		startTasks()
	}
	defer func() {
		_ = mainServer.Close()
		if h2Server != nil {
			_ = h2Server.Close()
		}
	}()
	for {
		select {
		case <-ctx.Done():
			shutdown, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			_ = mainServer.Shutdown(shutdown)
			if h2Server != nil {
				_ = h2Server.Shutdown(shutdown)
			}
			return nil
		case event := <-events:
			if ctx.Err() != nil {
				return nil
			}
			if event.required {
				if event.err == nil || errors.Is(event.err, http.ErrServerClosed) {
					return fmt.Errorf("%s listener stopped unexpectedly", event.name)
				}
				return fmt.Errorf("%s listener failed: %w", event.name, event.err)
			}
			fmt.Println("optional h2c listener stopped")
		}
	}
}
