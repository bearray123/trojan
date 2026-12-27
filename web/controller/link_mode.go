package controller

import (
	"errors"
	"strings"
	"sync"
	"time"
	"trojan/core"
	"trojan/trojan"
	"trojan/util"
)

const (
	linkModeStandard = "A"
	linkModeMitm     = "B"
	mitmProxyAddr    = "127.0.0.1"
	mitmProxyPort    = 1080
	mitmContainer    = "cve-2026-114015-mitm"
)

var (
	linkModeMu      sync.Mutex
	linkModeBusy    bool
	linkModeLastErr string
)

func markLinkModeBusy() bool {
	linkModeMu.Lock()
	defer linkModeMu.Unlock()
	if linkModeBusy {
		return false
	}
	linkModeBusy = true
	linkModeLastErr = ""
	return true
}

func clearLinkModeBusy() {
	linkModeMu.Lock()
	linkModeBusy = false
	linkModeMu.Unlock()
}

func setLinkModeError(msg string) {
	linkModeMu.Lock()
	linkModeLastErr = msg
	linkModeMu.Unlock()
}

func linkModeSwitchState() (busy bool, lastErr string) {
	linkModeMu.Lock()
	defer linkModeMu.Unlock()
	return linkModeBusy, linkModeLastErr
}

func currentLinkMode(present, enabled bool) string {
	if present && enabled {
		return linkModeMitm
	}
	return linkModeStandard
}

func mitmProxyState() string {
	out := strings.TrimSpace(util.ExecCommandWithResult("docker ps --filter name=" + mitmContainer + " --format {{.Status}}"))
	if out == "" {
		return "stopped"
	}
	return out
}

func ensureMitmProxy() error {
	running := strings.TrimSpace(util.ExecCommandWithResult("docker ps --filter name=" + mitmContainer + " --format {{.Names}}"))
	if strings.Contains(running, mitmContainer) {
		return nil
	}
	exists := strings.TrimSpace(util.ExecCommandWithResult("docker ps -a --filter name=" + mitmContainer + " --format {{.Names}}"))
	if !strings.Contains(exists, mitmContainer) {
		return errors.New("MITM 容器未创建，请先创建 cve-2026-114015-mitm")
	}
	if err := util.ExecCommand("docker start " + mitmContainer); err != nil {
		return err
	}
	return nil
}

func linkModePayload() map[string]interface{} {
	fp, present, _ := core.GetForwardProxy()
	busy, lastErr := linkModeSwitchState()
	return map[string]interface{}{
		"mode": currentLinkMode(present, fp.Enabled),
		"forwardProxy": map[string]interface{}{
			"present": present,
			"enabled": fp.Enabled,
			"addr":    fp.ProxyAddr,
			"port":    fp.ProxyPort,
		},
		"trojanState":    trojan.ActiveState(),
		"mitmproxyState": mitmProxyState(),
		"switching":      busy,
		"lastError":      lastErr,
	}
}

// LinkModeInfo 返回当前出站链路模式。
func LinkModeInfo() *ResponseBody {
	responseBody := ResponseBody{Msg: "success"}
	defer TimeCost(time.Now(), &responseBody)
	if _, _, err := core.GetForwardProxy(); err != nil {
		responseBody.Msg = err.Error()
		return &responseBody
	}
	responseBody.Data = linkModePayload()
	return &responseBody
}

// SetLinkMode 异步切换 A/B；避免同步重启 trojan 切断控制台自身连接导致假失败。
func SetLinkMode(mode string) *ResponseBody {
	responseBody := ResponseBody{Msg: "success"}
	defer TimeCost(time.Now(), &responseBody)

	target := strings.ToUpper(strings.TrimSpace(mode))
	if target != linkModeStandard && target != linkModeMitm {
		responseBody.Msg = "无效的模式，只能是 A 或 B"
		return &responseBody
	}
	if !markLinkModeBusy() {
		responseBody.Msg = "切换进行中，请稍候"
		return &responseBody
	}
	go func() {
		defer clearLinkModeBusy()
		// 给 HTTP 响应留出 flush 时间，再重启 trojan
		time.Sleep(700 * time.Millisecond)
		applyLinkMode(target)
	}()
	responseBody.Data = map[string]interface{}{"mode": target, "switching": true}
	return &responseBody
}

func applyLinkMode(target string) {
	wantEnabled := target == linkModeMitm
	prev, prevPresent, err := core.GetForwardProxy()
	if err != nil {
		setLinkModeError(err.Error())
		return
	}
	already := (prevPresent && prev.Enabled) == wantEnabled

	if !already {
		if wantEnabled {
			if err := ensureMitmProxy(); err != nil {
				setLinkModeError("启动 MITM 代理失败: " + err.Error())
				return
			}
		}
		if !core.SetForwardProxy(wantEnabled, mitmProxyAddr, mitmProxyPort) {
			setLinkModeError("写入 forward_proxy 配置失败")
			return
		}
		if err := trojan.Restart(); err != nil {
			_ = rollbackForwardProxy(prevPresent, prev)
			_ = trojan.Restart()
			setLinkModeError("重启 trojan 失败，已回滚: " + err.Error())
			return
		}
		fp, present, verr := core.GetForwardProxy()
		if verr != nil || (present && fp.Enabled) != wantEnabled {
			_ = rollbackForwardProxy(prevPresent, prev)
			_ = trojan.Restart()
			setLinkModeError("切换后配置校验失败，已回滚")
			return
		}
		if state := trojan.ActiveState(); state != "active" {
			_ = rollbackForwardProxy(prevPresent, prev)
			_ = trojan.Restart()
			setLinkModeError("trojan 服务未恢复为 active(" + state + ")，已回滚")
			return
		}
	} else if wantEnabled {
		if err := ensureMitmProxy(); err != nil {
			setLinkModeError("启动 MITM 代理失败: " + err.Error())
			return
		}
	}
	setLinkModeError("")
}

func rollbackForwardProxy(present bool, prev core.ForwardProxy) bool {
	if present && prev.Enabled {
		return core.SetForwardProxy(true, prev.ProxyAddr, prev.ProxyPort)
	}
	return core.SetForwardProxy(false, "", 0)
}
