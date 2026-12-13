package util

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func fakeCommands(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return dir
}
func executable(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+body), 0755); err != nil {
		t.Fatal(err)
	}
}
func TestSystemctlFailsOnceWithoutReplacingOrRetrying(t *testing.T) {
	dir := fakeCommands(t)
	calls := filepath.Join(dir, "calls")
	t.Setenv("FIXTURE_CALLS", calls)
	executable(t, filepath.Join(dir, "systemctl"), `printf '%s\n' "$*" >> "$FIXTURE_CALLS"
echo 'Failed to get D-Bus connection'
exit 1
`)
	for _, name := range []string{"curl", "chmod"} {
		executable(t, filepath.Join(dir, name), `echo forbidden >> "$FIXTURE_CALLS"; exit 99`)
	}
	if err := SystemctlStart("trojan"); err == nil {
		t.Fatal("failed start reported success")
	}
	_ = ExecCommandWithResult("systemctl status trojan")
	data, _ := os.ReadFile(calls)
	if string(data) != "start trojan\nstatus trojan\n" {
		t.Fatalf("unexpected attempts/side effects: %q", data)
	}
}
func TestSystemctlChecksObservedStateAndBoundsWaiting(t *testing.T) {
	dir := fakeCommands(t)
	executable(t, filepath.Join(dir, "systemctl"), `if [ "$1" = is-active ]; then echo inactive; exit 3; fi
exit 0
`)
	if err := SystemctlStart("trojan"); err == nil {
		t.Fatal("inactive start reported success")
	}
	if err := SystemctlStop("trojan"); err != nil {
		t.Fatalf("inactive stop should succeed: %v", err)
	}
	executable(t, filepath.Join(dir, "systemctl"), "exec /bin/sleep 10\n")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if _, err := runSystemctl(ctx, "trojan", "start"); err == nil || !strings.Contains(err.Error(), "may still be running") {
		t.Fatalf("timeout result: %v", err)
	}
}
func TestProcessFixture(t *testing.T) {
	switch os.Getenv("TROJAN_PROCESS_FIXTURE") {
	case "idle":
		time.Sleep(time.Minute)
		os.Exit(0)
	case "flood":
		for i := 0; i < 400; i++ {
			fmt.Println("line", i)
		}
		os.Exit(0)
	case "long":
		fmt.Println(strings.Repeat("x", 128*1024))
		os.Exit(0)
	case "command":
		if err := ExecCommand(`i=0; while [ "$i" -lt 1500 ]; do printf 'OUT\n'; printf 'ERR\n' >&2; i=$((i+1)); done; printf '%0131072d\n' 0`); err != nil {
			os.Exit(2)
		}
		os.Exit(0)
	}
}
func childProcess(ctx context.Context, mode string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestProcessFixture$")
	cmd.Env = append(os.Environ(), "TROJAN_PROCESS_FIXTURE="+mode)
	return cmd
}
func TestLogStreamCancelsIdleAndBlockedProducerAndReapsChild(t *testing.T) {
	for _, mode := range []string{"idle", "flood"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			cmd := childProcess(ctx, mode)
			lines, err := startLogStream(ctx, cancel, cmd)
			if err != nil {
				t.Fatal(err)
			}
			if mode == "flood" {
				time.Sleep(40 * time.Millisecond)
			}
			cancel()
			done := make(chan struct{})
			go func() {
				for range lines {
				}
				close(done)
			}()
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				t.Fatal("producer did not stop")
			}
			if cmd.ProcessState == nil {
				t.Fatal("child was not waited/reaped")
			}
		})
	}
}
func TestLogStreamHandlesEOFAndLongLines(t *testing.T) {
	for _, mode := range []string{"flood", "long"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			cmd := childProcess(ctx, mode)
			lines, err := startLogStream(ctx, cancel, cmd)
			if err != nil {
				t.Fatal(err)
			}
			count := 0
			for line := range lines {
				count++
				if mode == "long" && len(line) != 128*1024 {
					t.Fatal("long line truncated")
				}
			}
			if mode == "flood" && count != 400 || mode == "long" && count != 1 {
				t.Fatalf("line count: %d", count)
			}
			if cmd.ProcessState == nil || !cmd.ProcessState.Success() {
				t.Fatal("child did not exit cleanly")
			}
		})
	}
}
func TestExecCommandStreamsBothPipesAndLongOutput(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := childProcess(ctx, "command").CombinedOutput()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(out), "OUT\n") != 1500 || strings.Count(string(out), "ERR\n") != 1500 || !strings.Contains(string(out), strings.Repeat("0", 128*1024)) {
		t.Fatal("output was truncated")
	}
	if err := ExecCommand("exit 7"); err == nil {
		t.Fatal("exit error swallowed")
	}
}
func TestPortProbeActivelyClosesTCPConnection(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	closed := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			closed <- err
			return
		}
		defer conn.Close()
		_ = conn.SetReadDeadline(time.Now().Add(time.Second))
		var b [1]byte
		_, err = conn.Read(b[:])
		closed <- err
	}()
	if !PortIsUse(listener.Addr().(*net.TCPAddr).Port) {
		t.Fatal("open TCP port not detected")
	}
	select {
	case err := <-closed:
		if err == nil || err.Error() != "EOF" {
			t.Fatalf("connection not actively closed: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("accepted connection remained open")
	}
}
