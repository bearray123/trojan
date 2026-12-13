package controller

import (
	"context"
	"errors"
	"net/http"
	"os/exec"
	"time"
	"unicode/utf8"

	"github.com/gin-gonic/gin"
)

const qrDataLimit = 2048
const qrTimeout = 3 * time.Second

func QRCode(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	var data string
	if c.Request.Method == http.MethodPost {
		c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, qrDataLimit*4+1024)
		if err := c.Request.ParseForm(); err != nil {
			c.String(http.StatusBadRequest, "invalid QR request")
			return
		}
		data = c.Request.PostForm.Get("data")
	} else {
		data = c.Query("data")
	}
	if data == "" || len(data) > qrDataLimit || !utf8.ValidString(data) {
		c.String(http.StatusBadRequest, "QR data must contain 1 to 2048 UTF-8 bytes")
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), qrTimeout)
	defer cancel()
	out, err := encodeQR(ctx, data)
	if err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			c.String(http.StatusGatewayTimeout, "QR generation timed out")
		} else {
			c.String(http.StatusInternalServerError, "QR generation failed")
		}
		return
	}
	c.Data(http.StatusOK, "image/png", out)
}

func encodeQR(ctx context.Context, data string) ([]byte, error) {
	return exec.CommandContext(ctx, "qrencode", "-t", "PNG", "-o", "-", "-s", "6", "-m", "2", "--", data).Output()
}
