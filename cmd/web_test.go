package cmd

import (
	"net"
	"os"
	"os/exec"
	"testing"
)

func TestWebCommandChild(t *testing.T) {
	mode := os.Getenv("TROJAN_WEB_COMMAND_CHILD")
	if mode == "" {
		return
	}
	args := []string{"web", "--host", "127.0.0.1", "--port", os.Getenv("TROJAN_WEB_TEST_PORT")}
	if mode == "tls" {
		args = append(args, "--ssl")
	}
	rootCmd.SetArgs(args)
	Execute()
	os.Exit(0)
}
func TestWebCommandPropagatesStartupErrorsAsNonZeroExit(t *testing.T) {
	if os.Getenv("TROJAN_TEST_ROOT") == "" {
		t.Skip("requires isolated configuration and manager paths")
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	_, port, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"bind", "tls"} {
		command := exec.Command(os.Args[0], "-test.run=^TestWebCommandChild$")
		command.Env = append(os.Environ(), "TROJAN_WEB_COMMAND_CHILD="+mode, "TROJAN_WEB_TEST_PORT="+port)
		if out, err := command.CombinedOutput(); err == nil {
			t.Fatalf("%s startup returned success: %s", mode, out)
		} else if exit, ok := err.(*exec.ExitError); !ok || exit.ExitCode() != 1 {
			t.Fatalf("unexpected child exit: %v", err)
		}
	}
}
