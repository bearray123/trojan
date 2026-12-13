package web

import (
	"fmt"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
)

// Only route templates enter logs. Raw URL, query, headers, body and panic values do not.
func requestLogger() gin.HandlerFunc {
	return func(c *gin.Context) {
		started := time.Now()
		c.Next()
		route := c.FullPath()
		if route == "" {
			route = "[unmatched]"
		}
		fmt.Fprintf(gin.DefaultWriter, "%s %s %d %s\n", c.Request.Method, route, c.Writer.Status(), time.Since(started))
	}
}

func requestRecovery() gin.HandlerFunc {
	return func(c *gin.Context) {
		defer func() {
			if recover() != nil {
				route := c.FullPath()
				if route == "" {
					route = "[unmatched]"
				}
				fmt.Fprintf(gin.DefaultErrorWriter, "recovered request panic: %s %s\n", c.Request.Method, route)
				c.AbortWithStatus(http.StatusInternalServerError)
			}
		}()
		c.Next()
	}
}
