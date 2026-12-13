package controller

import (
	"context"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
)

func qrFixture(t *testing.T, body string) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "qrencode")
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+body), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	return dir
}
func TestQRDataIsAValueAfterOptionTerminator(t *testing.T) {
	dir := qrFixture(t, "printf '%s\\n' \"$@\" > \"$QR_FIXTURE_ARGS\"\nprintf '\\211PNG\\r\\n\\032\\n'\n")
	path := filepath.Join(dir, "arguments")
	t.Setenv("QR_FIXTURE_ARGS", path)
	input := "--read-from=DUMMY_NOT_A_FILE"
	out, err := encodeQR(context.Background(), input)
	if err != nil || len(out) < 8 {
		t.Fatalf("QR failed: %v", err)
	}
	data, _ := os.ReadFile(path)
	if string(data) != "-t\nPNG\n-o\n-\n-s\n6\n-m\n2\n--\n"+input+"\n" {
		t.Fatalf("data entered option position: %q", data)
	}
}
func TestQRRequestValidationAndCancellation(t *testing.T) {
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.GET("/qr", QRCode)
	router.POST("/qr", QRCode)
	for _, value := range []string{"", strings.Repeat("x", qrDataLimit+1), string([]byte{255})} {
		request := httptest.NewRequest("GET", "/qr?data="+url.QueryEscape(value), nil)
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		if response.Code != 400 || response.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("invalid input was accepted or cached")
		}
	}
	qrFixture(t, "exec /bin/sleep 10\n")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	request := httptest.NewRequest("POST", "/qr", strings.NewReader("data=DUMMY")).WithContext(ctx)
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != 504 {
		t.Fatalf("deadline not bounded: %d", response.Code)
	}
}

func TestQRRealEncoderFixture(t *testing.T) {
	root := os.Getenv("TROJAN_TEST_ROOT")
	if root == "" {
		t.Skip("real encoder fixture requires explicit isolated test root")
	}
	if !strings.HasPrefix(filepath.Base(root), "trojan-remediation-") {
		t.Fatal("unsafe fixture root")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	png, err := encodeQR(ctx, "trojan://TEST_ONLY@audit.invalid:443#Fixture")
	if err != nil {
		t.Fatalf("installed QR encoder is not available in isolated fixture: %v", err)
	}
	if len(png) < 8 || string(png[:8]) != "\x89PNG\r\n\x1a\n" {
		t.Fatal("encoder did not return PNG")
	}
	if err := os.WriteFile(filepath.Join(root, "data", "qr-fixture.png"), png, 0600); err != nil {
		t.Fatal(err)
	}
}
