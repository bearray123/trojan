package util

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"time"
)

const serviceCommandTimeout = 20 * time.Second

func runSystemctl(ctx context.Context, name, operation string) (string, error) {
	switch name {
	case "trojan", "trojan.service", "trojan-web", "trojan-web.service":
	default:
		return "", errors.New("unsupported service")
	}
	switch operation {
	case "start", "stop", "restart", "enable", "status", "is-active":
	default:
		return "", errors.New("unsupported service operation")
	}
	out, err := exec.CommandContext(ctx, "systemctl", operation, name).CombinedOutput()
	if ctx.Err() != nil {
		return string(out), fmt.Errorf("systemctl %s %s: %w (the service job may still be running)", operation, name, ctx.Err())
	}
	if err != nil {
		return string(out), fmt.Errorf("systemctl %s %s: %w", operation, name, err)
	}
	return string(out), nil
}

func systemctlBase(name, operation string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), serviceCommandTimeout)
	defer cancel()
	return runSystemctl(ctx, name, operation)
}

func serviceChange(name, operation string) error {
	ctx, cancel := context.WithTimeout(context.Background(), serviceCommandTimeout)
	defer cancel()
	if _, err := runSystemctl(ctx, name, operation); err != nil {
		return err
	}
	state, err := runSystemctl(ctx, name, "is-active")
	state = strings.TrimSpace(state)
	if operation == "stop" && (state == "inactive" || state == "failed") {
		return nil
	}
	if operation != "stop" && err == nil && state == "active" {
		return nil
	}
	return fmt.Errorf("systemctl %s completed but service state is %q", operation, state)
}
func SystemctlStart(name string) error   { return serviceChange(name, "start") }
func SystemctlStop(name string) error    { return serviceChange(name, "stop") }
func SystemctlRestart(name string) error { return serviceChange(name, "restart") }
func SystemctlEnable(name string) error  { _, err := systemctlBase(name, "enable"); return err }
func SystemctlStatus(name string) string { out, _ := systemctlBase(name, "status"); return out }

// CheckCommandExists 检查命令是否存在
func CheckCommandExists(command string) bool {
	if _, err := exec.LookPath(command); err != nil {
		return false
	}
	return true
}

// RunWebShell 运行网上的脚本
func RunWebShell(webShellPath string) {
	if !strings.HasPrefix(webShellPath, "http") && !strings.HasPrefix(webShellPath, "https") {
		fmt.Printf("shell path must start with http or https!")
		return
	}
	resp, err := http.Get(webShellPath)
	if err != nil {
		fmt.Println(err.Error())
		return
	}
	defer resp.Body.Close()
	installShell, err := io.ReadAll(resp.Body)
	if err != nil {
		fmt.Println(err.Error())
	}
	ExecCommand(string(installShell))
}

// ExecCommand streams output without reader/channel ownership races.
func ExecCommand(command string) error {
	cmd := exec.Command("bash", "-c", command)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

// ExecCommandWithResult never downloads, replaces or retries system commands.
func ExecCommandWithResult(command string) string {
	ctx, cancel := context.WithTimeout(context.Background(), serviceCommandTimeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, "bash", "-c", command).CombinedOutput()
	if ctx.Err() != nil {
		return ""
	}
	if err != nil && !strings.Contains(err.Error(), "exit status") {
		return ""
	}
	return string(out)
}
