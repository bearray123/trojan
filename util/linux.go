package util

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// PortIsUse 判断端口是否占用
func PortIsUse(port int) bool {
	tcpConn, tcpError := net.DialTimeout("tcp", fmt.Sprintf(":%d", port), time.Millisecond*50)
	if tcpConn != nil {
		_ = tcpConn.Close()
	}
	udpAddr, _ := net.ResolveUDPAddr("udp4", fmt.Sprintf(":%d", port))
	udpConn, udpError := net.ListenUDP("udp", udpAddr)
	if udpConn != nil {
		defer udpConn.Close()
	}
	return tcpError == nil || udpError != nil
}

// RandomPort 获取没占用的随机端口
func RandomPort() int {
	for {
		rand.New(rand.NewSource(time.Now().UnixNano()))
		newPort := rand.Intn(65536)
		if !PortIsUse(newPort) {
			return newPort
		}
	}
}

// IsExists 检测指定路径文件或者文件夹是否存在
func IsExists(path string) bool {
	_, err := os.Stat(path) //os.Stat获取文件信息
	if err != nil {
		if os.IsExist(err) {
			return true
		}
		return false
	}
	return true
}

// GetLocalIP 获取本机ipv4地址
func GetLocalIP() string {
	resp, err := http.Get("http://api.ipify.org")
	if err != nil {
		resp, _ = http.Get("http://icanhazip.com")
	}
	defer resp.Body.Close()
	s, _ := io.ReadAll(resp.Body)
	return string(s)
}

// InstallPack 安装指定名字软件
func InstallPack(name string) {
	if !CheckCommandExists(name) {
		if CheckCommandExists("yum") {
			ExecCommand("yum install -y " + name)
		} else if CheckCommandExists("apt-get") {
			ExecCommand("apt-get update")
			ExecCommand("apt-get install -y " + name)
		}
	}
}

// OpenPort 开通指定端口
func OpenPort(port int) {
	if CheckCommandExists("firewall-cmd") {
		ExecCommand(fmt.Sprintf("firewall-cmd --zone=public --add-port=%d/tcp --add-port=%d/udp --permanent >/dev/null 2>&1", port, port))
		ExecCommand("firewall-cmd --reload >/dev/null 2>&1")
	} else {
		if len(ExecCommandWithResult(fmt.Sprintf(`iptables -nvL --line-number|grep -w "%d"`, port))) > 0 {
			return
		}
		ExecCommand(fmt.Sprintf("iptables -I INPUT -p tcp --dport %d -j ACCEPT", port))
		ExecCommand(fmt.Sprintf("iptables -I INPUT -p udp --dport %d -j ACCEPT", port))
		ExecCommand(fmt.Sprintf("iptables -I OUTPUT -p udp --sport %d -j ACCEPT", port))
		ExecCommand(fmt.Sprintf("iptables -I OUTPUT -p tcp --sport %d -j ACCEPT", port))
	}
}

// Log follows logs until the CLI is interrupted.
func Log(serviceName string, line int) {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	result, err := LogChan(ctx, serviceName, "-n "+strconv.Itoa(line))
	if err != nil {
		fmt.Println(err)
		return
	}
	for text := range result {
		fmt.Println(text)
	}
}

func LogChan(parent context.Context, serviceName, param string) (<-chan string, error) {
	if serviceName != "trojan" && serviceName != "trojan-web" {
		return nil, errors.New("unsupported log service")
	}
	args := []string{"-f", "-u", serviceName, "-o", "cat"}
	fields := strings.Fields(param)
	if len(fields) == 1 && fields[0] == "--no-tail" {
		args = append(args, "--no-tail")
	} else if len(fields) == 2 && fields[0] == "-n" {
		count, err := strconv.Atoi(fields[1])
		if err != nil || count < 0 {
			return nil, errors.New("invalid log line count")
		}
		args = append(args, "-n", strconv.Itoa(count))
	} else {
		return nil, errors.New("invalid log arguments")
	}
	ctx, cancel := context.WithCancel(parent)
	cmd := exec.CommandContext(ctx, "journalctl", args...)
	return startLogStream(ctx, cancel, cmd)
}

func startLogStream(ctx context.Context, cancel context.CancelFunc, cmd *exec.Cmd) (<-chan string, error) {
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		cancel()
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		cancel()
		_ = stdout.Close()
		return nil, err
	}
	lines := make(chan string, 100)
	go func() {
		defer close(lines)
		defer cancel()
		scanner := bufio.NewScanner(stdout)
		scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	scan:
		for scanner.Scan() {
			select {
			case lines <- scanner.Text():
			case <-ctx.Done():
				break scan
			}
		}
		scanErr := scanner.Err()
		interrupted := ctx.Err() != nil
		if scanErr != nil || interrupted {
			cancel()
		}
		_ = stdout.Close()
		waitErr := cmd.Wait()
		if scanErr != nil && !interrupted {
			fmt.Println("log stream read failed:", scanErr)
		}
		if waitErr != nil && !interrupted && scanErr == nil {
			fmt.Println("log stream process exited:", waitErr)
		}
	}()
	return lines, nil
}
