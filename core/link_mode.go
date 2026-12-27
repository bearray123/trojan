package core

import (
	"encoding/json"
	"os"

	"github.com/tidwall/sjson"
)

// ForwardProxy 对应 trojan-go 的 forward_proxy（SOCKS5 前置代理）配置块。
type ForwardProxy struct {
	Enabled   bool   `json:"enabled"`
	ProxyAddr string `json:"proxy_addr"`
	ProxyPort int    `json:"proxy_port"`
	Username  string `json:"username"`
	Password  string `json:"password"`
}

// GetForwardProxy 返回当前 forward_proxy 配置块，以及该键是否存在于配置中。
func GetForwardProxy() (ForwardProxy, bool, error) {
	var fp ForwardProxy
	data, err := os.ReadFile(serverConfigPath())
	if err != nil {
		return fp, false, err
	}
	if err := validateConfigJSON(data); err != nil {
		return fp, false, err
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(data, &doc); err != nil {
		return fp, false, err
	}
	raw, present := doc["forward_proxy"]
	if !present {
		return fp, false, nil
	}
	if err := json.Unmarshal(raw, &fp); err != nil {
		return fp, true, err
	}
	return fp, true, nil
}

// SetForwardProxy 写入（enabled=true）或移除（enabled=false）forward_proxy 配置块。
func SetForwardProxy(enabled bool, addr string, port int) bool {
	if enabled {
		return updateConfig(map[string]interface{}{
			"forward_proxy": map[string]interface{}{
				"enabled":    true,
				"proxy_addr": addr,
				"proxy_port": port,
				"username":   "",
				"password":   "",
			},
		})
	}
	return deleteConfigKey("forward_proxy")
}

// deleteConfigKey 在写锁与原子写保护下删除一个顶层键。
func deleteConfigKey(key string) bool {
	err := withConfigWrite("", func(target string) error {
		data, err := os.ReadFile(target)
		if err != nil {
			return err
		}
		if err := validateConfigJSON(data); err != nil {
			return err
		}
		data, err = sjson.DeleteBytes(data, key)
		if err != nil {
			return err
		}
		return writeConfigAtomic(target, data)
	})
	return err == nil
}
