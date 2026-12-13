package web

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	jwt "github.com/golang-jwt/jwt/v4"
	"golang.org/x/net/http2"
)

func requireIsolatedTestPaths(t *testing.T) {
	t.Helper()
	root := os.Getenv("TROJAN_TEST_ROOT")
	if root == "" {
		t.Skip("requires explicit TROJAN_TEST_ROOT; no production paths may be used")
	}
	if !filepath.IsAbs(root) || !strings.HasPrefix(filepath.Base(root), "trojan-remediation-") {
		t.Fatal("invalid dedicated test root")
	}
	resolved, err := filepath.EvalSymlinks(root)
	if err != nil || resolved != filepath.Clean(root) {
		t.Fatal("test root must be canonical")
	}
	for _, key := range []string{"TROJAN_CONFIG_PATH", "TROJAN_MANAGER_DB_PATH", "TROJAN_OPS_DATA_DIR"} {
		path := os.Getenv(key)
		resolved, err := filepath.EvalSymlinks(path)
		if err != nil {
			t.Fatalf("%s must exist in sandbox", key)
		}
		relative, err := filepath.Rel(root, resolved)
		if err != nil || relative == "." || strings.HasPrefix(relative, "..") || filepath.IsAbs(relative) {
			t.Fatalf("%s is outside sandbox", key)
		}
	}
}
func fixtureAuthorization(t *testing.T, role string) string {
	t.Helper()
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{"username": "fixture", "role": role, "exp": time.Now().Add(time.Minute).Unix(), "orig_iat": time.Now().Unix()})
	signed, err := token.SignedString([]byte(getSecretKey()))
	if err != nil {
		t.Fatal(err)
	}
	return "Bearer " + signed
}
func TestQRGetPostAuthorizationAndNoStore(t *testing.T) {
	requireIsolatedTestPaths(t)
	gin.SetMode(gin.TestMode)
	dir := t.TempDir()
	binary := filepath.Join(dir, "qrencode")
	if err := os.WriteFile(binary, []byte("#!/bin/sh\nprintf '\\211PNG\\r\\n\\032\\n'\n"), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	router := newRouter(10, false)
	for _, method := range []string{"GET", "POST"} {
		for _, tc := range []struct {
			role   string
			status int
		}{{"", 401}, {"user", 403}, {"admin", 200}} {
			path := "/common/qrcode"
			var body io.Reader
			if method == "GET" {
				path += "?data=FIXTURE"
			} else {
				body = strings.NewReader("data=FIXTURE")
			}
			req := httptest.NewRequest(method, path, body)
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			if tc.role != "" {
				req.Header.Set("Authorization", fixtureAuthorization(t, tc.role))
			}
			response := httptest.NewRecorder()
			router.ServeHTTP(response, req)
			if response.Code != tc.status {
				t.Fatalf("%s/%s: %d %s", method, tc.role, response.Code, response.Body.String())
			}
			if response.Header().Get("Cache-Control") != "no-store" {
				t.Fatal("sensitive response can be cached")
			}
		}
	}
}
func TestLoggerAndRecoveryNeverDumpSensitiveRequestData(t *testing.T) {
	gin.SetMode(gin.TestMode)
	var logs bytes.Buffer
	oldOut, oldErr := gin.DefaultWriter, gin.DefaultErrorWriter
	gin.DefaultWriter = &logs
	gin.DefaultErrorWriter = &logs
	t.Cleanup(func() { gin.DefaultWriter = oldOut; gin.DefaultErrorWriter = oldErr })
	router := gin.New()
	router.Use(requestLogger(), requestRecovery())
	router.POST("/panic", func(c *gin.Context) { panic("DUMMY_SENTINEL_PANIC") })
	req := httptest.NewRequest("POST", "/panic?data=trojan%3A%2F%2FDUMMY_SENTINEL_QUERY&token=DUMMY_SENTINEL_TOKEN", strings.NewReader("DUMMY_SENTINEL_BODY"))
	req.Header.Set("Authorization", "Bearer DUMMY_SENTINEL_HEADER")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, req)
	if response.Code != 500 {
		t.Fatal("panic not recovered")
	}
	if strings.Contains(logs.String(), "DUMMY_SENTINEL") || strings.Contains(logs.String(), "token=") || strings.Contains(logs.String(), "trojan") {
		t.Fatalf("sensitive request was logged: %s", logs.String())
	}
	if !strings.Contains(logs.String(), "POST /panic 500") {
		t.Fatal("safe diagnostics missing")
	}
}
func TestControlFailureIsNotReportedAsSuccess(t *testing.T) {
	requireIsolatedTestPaths(t)
	gin.SetMode(gin.TestMode)
	dir := t.TempDir()
	calls := filepath.Join(dir, "calls")
	t.Setenv("FIXTURE_CONTROL_CALLS", calls)
	script := "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"$FIXTURE_CONTROL_CALLS\"\necho 'Failed to get D-Bus connection'\nexit 1\n"
	if err := os.WriteFile(filepath.Join(dir, "systemctl"), []byte(script), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	router := newRouter(10, false)
	for _, action := range []string{"start", "stop", "restart"} {
		req := httptest.NewRequest("POST", "/trojan/"+action, nil)
		req.Header.Set("Authorization", fixtureAuthorization(t, "admin"))
		response := httptest.NewRecorder()
		router.ServeHTTP(response, req)
		if response.Code != 200 || strings.Contains(response.Body.String(), `"Msg":"success"`) {
			t.Fatalf("control falsely succeeded: %s", response.Body.String())
		}
	}
	data, _ := os.ReadFile(calls)
	if string(data) != "start trojan\nstop trojan\nrestart trojan\n" {
		t.Fatalf("unexpected retry/system command: %s", data)
	}
}
func TestInvalidConfigurationProducesHandledError(t *testing.T) {
	requireIsolatedTestPaths(t)
	path := filepath.Join(t.TempDir(), "bad.json")
	if err := os.WriteFile(path, []byte(`{"truncated":`), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TROJAN_CONFIG_PATH", path)
	router := newRouter(10, false)
	req := httptest.NewRequest("GET", "/trojan/user", nil)
	req.Header.Set("Authorization", fixtureAuthorization(t, "admin"))
	response := httptest.NewRecorder()
	router.ServeHTTP(response, req)
	if response.Code != 200 || strings.Contains(response.Body.String(), `"Msg":"success"`) || !strings.Contains(response.Body.String(), "configuration") {
		t.Fatalf("invalid config result: %s", response.Body.String())
	}
}
func freeWebAddress(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	listener.Close()
	return address
}
func TestWebBindingFailuresDoNotStartTasks(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	var calls atomic.Int32
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) })
	if err := serveWeb(context.Background(), handler, listener.Addr().String(), "", false, nil, func() { calls.Add(1) }); err == nil {
		t.Fatal("main bind failure swallowed")
	}
	primary := freeWebAddress(t)
	if err := serveWeb(context.Background(), handler, primary, listener.Addr().String(), true, nil, func() { calls.Add(1) }); err == nil {
		t.Fatal("required h2c failure swallowed")
	}
	if calls.Load() != 0 {
		t.Fatal("tasks started before listener preflight")
	}
	reopened, err := net.Listen("tcp", primary)
	if err != nil {
		t.Fatalf("failed startup leaked main listener: %v", err)
	}
	reopened.Close()
}
func TestOptionalH2FailureDoesNotStopPrimaryAndCancellationClosesIt(t *testing.T) {
	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()
	address := freeWebAddress(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- serveWeb(ctx, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }), address, occupied.Addr().String(), false, nil, nil)
	}()
	client := &http.Client{Timeout: time.Second}
	var response *http.Response
	for i := 0; i < 100; i++ {
		response, err = client.Get("http://" + address)
		if err == nil {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != 204 {
		t.Fatal("primary unavailable")
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("shutdown hung")
	}
	reopened, err := net.Listen("tcp", address)
	if err != nil {
		t.Fatal("shutdown leaked primary listener")
	}
	reopened.Close()
}
func TestUpdatedHTTP2H2CNormalRequest(t *testing.T) {
	primary, h2Address := freeWebAddress(t), freeWebAddress(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- serveWeb(ctx, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }), primary, h2Address, true, nil, nil)
	}()
	defer func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(4 * time.Second):
			t.Error("shutdown timeout")
		}
	}()
	transport := &http2.Transport{AllowHTTP: true, DialTLSContext: func(ctx context.Context, network, address string, _ *tls.Config) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, address)
	}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: time.Second}
	var response *http.Response
	var err error
	for i := 0; i < 100; i++ {
		response, err = client.Get("http://" + h2Address)
		if err == nil {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != 204 || response.ProtoMajor != 2 {
		t.Fatal("h2c compatibility regression")
	}
}

func TestFailedLogLevelWriteDoesNotControlService(t *testing.T) {
	requireIsolatedTestPaths(t)
	path := filepath.Join(t.TempDir(), "bad.json")
	if err := os.WriteFile(path, []byte(`{"truncated":`), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TROJAN_CONFIG_PATH", path)
	dir := t.TempDir()
	calls := filepath.Join(dir, "calls")
	t.Setenv("FIXTURE_CONTROL_CALLS", calls)
	if err := os.WriteFile(filepath.Join(dir, "systemctl"), []byte("#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"$FIXTURE_CONTROL_CALLS\"\necho active\nexit 0\n"), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	router := newRouter(10, false)
	req := httptest.NewRequest("POST", "/trojan/loglevel", strings.NewReader("level=1"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Authorization", fixtureAuthorization(t, "admin"))
	response := httptest.NewRecorder()
	router.ServeHTTP(response, req)
	if response.Code != 200 || strings.Contains(response.Body.String(), `"Msg":"success"`) || !strings.Contains(response.Body.String(), "write Trojan configuration failed") {
		t.Fatalf("write failure not handled: %s", response.Body.String())
	}
	if _, err := os.Stat(calls); !os.IsNotExist(err) {
		t.Fatal("configuration write failure still controlled service")
	}
}
func TestTLSHTTP2NormalRequest(t *testing.T) {
	seed := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
	pair := seed.TLS.Certificates
	transport := seed.Client().Transport.(*http.Transport).Clone()
	transport.ForceAttemptHTTP2 = true
	seed.Close()
	defer transport.CloseIdleConnections()
	address := freeWebAddress(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- serveWeb(ctx, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }), address, "", false, &tls.Config{MinVersion: tls.VersionTLS12, Certificates: pair}, nil)
	}()
	defer func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(4 * time.Second):
			t.Error("shutdown timeout")
		}
	}()
	client := &http.Client{Transport: transport, Timeout: time.Second}
	var response *http.Response
	var err error
	for i := 0; i < 100; i++ {
		response, err = client.Get("https://" + address)
		if err == nil {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != 204 || response.ProtoMajor != 2 {
		t.Fatal("TLS/HTTP2 compatibility regression")
	}
}
