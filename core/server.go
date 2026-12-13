package core

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/tidwall/pretty"
	"github.com/tidwall/sjson"
)

var configPath = "/usr/local/etc/trojan/config.json"
var configWriteMu sync.Mutex

func serverConfigPath() string {
	if path := os.Getenv("TROJAN_CONFIG_PATH"); path != "" {
		return path
	}
	return configPath
}

// ServerConfig 结构体
type ServerConfig struct {
	Config
	SSl       ServerSSL `json:"ssl"`
	Tcp       ServerTCP `json:"tcp"`
	Mux       Mux       `json:"mux"`
	Mysql     Mysql     `json:"mysql"`
	Websocket Websocket `json:"websocket"`
	API       API       `json:"api"`
}

// ServerSSL 结构体
type ServerSSL struct {
	SSL
	Key                string `json:"key"`
	KeyPassword        string `json:"key_password"`
	PreferServerCipher bool   `json:"prefer_server_cipher"`
	SessionTimeout     int    `json:"session_timeout"`
	PlainHttpResponse  string `json:"plain_http_response"`
	Dhparam            string `json:"dhparam"`
}

// ServerTCP 结构体
type ServerTCP struct {
	TCP
	PreferIPv4 bool `json:"prefer_ipv4"`
}

// Load is retained for raw configuration consumers. Structured consumers use GetConfig.
func Load(path string) []byte {
	if path == "" {
		path = serverConfigPath()
	}
	data, _ := os.ReadFile(path)
	return data
}

// GetConfig reads one complete snapshot; callers must handle invalid configuration.
func GetConfig() (*ServerConfig, error) {
	data, err := os.ReadFile(serverConfigPath())
	if err != nil {
		return nil, fmt.Errorf("read Trojan configuration: %w", err)
	}
	if err := validateConfigJSON(data); err != nil {
		return nil, err
	}
	var config ServerConfig
	if err := json.Unmarshal(data, &config); err != nil {
		return nil, fmt.Errorf("decode Trojan configuration: %w", err)
	}
	return &config, nil
}

func GetMysql() (*Mysql, error) {
	config, err := GetConfig()
	if err != nil {
		return nil, err
	}
	return &config.Mysql, nil
}

func validateConfigJSON(data []byte) error {
	var object map[string]json.RawMessage
	if err := json.Unmarshal(data, &object); err != nil {
		return errors.New("invalid Trojan configuration JSON")
	}
	if object == nil {
		return errors.New("Trojan configuration must be a JSON object")
	}
	return nil
}

// Resolve the target before locking so CLI and Web writers share a lock even via symlinks.
func configTarget(path string) (string, error) {
	if path == "" {
		path = serverConfigPath()
	}
	absolute, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	target, err := filepath.EvalSymlinks(absolute)
	if err == nil {
		return target, nil
	}
	if !os.IsNotExist(err) {
		return "", err
	}
	if _, statErr := os.Lstat(absolute); statErr == nil {
		return "", err
	} // broken symlink
	parent, parentErr := filepath.EvalSymlinks(filepath.Dir(absolute))
	if parentErr != nil {
		return "", parentErr
	}
	return filepath.Join(parent, filepath.Base(absolute)), nil
}

func withConfigWrite(path string, update func(string) error) error {
	target, err := configTarget(path)
	if err != nil {
		return err
	}
	configWriteMu.Lock()
	defer configWriteMu.Unlock()
	lock, err := os.OpenFile(target+".lock", os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return fmt.Errorf("open configuration lock: %w", err)
	}
	defer lock.Close()
	deadline := time.Now().Add(5 * time.Second)
	for {
		err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			break
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EAGAIN) {
			return err
		}
		if time.Now().After(deadline) {
			return errors.New("configuration update lock timeout")
		}
		time.Sleep(10 * time.Millisecond)
	}
	defer syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
	return update(target)
}

func writeConfigAtomic(target string, data []byte) error {
	if err := validateConfigJSON(data); err != nil {
		return err
	}
	mode := os.FileMode(0600)
	var owner *syscall.Stat_t
	if info, err := os.Stat(target); err == nil {
		if !info.Mode().IsRegular() {
			return errors.New("configuration target is not a regular file")
		}
		mode = info.Mode().Perm()
		owner, _ = info.Sys().(*syscall.Stat_t)
	} else if !os.IsNotExist(err) {
		return err
	}
	temporary, err := os.CreateTemp(filepath.Dir(target), "."+filepath.Base(target)+".tmp-*")
	if err != nil {
		return err
	}
	name := temporary.Name()
	defer os.Remove(name)
	defer temporary.Close()
	if owner != nil {
		if err := temporary.Chown(int(owner.Uid), int(owner.Gid)); err != nil {
			return err
		}
	}
	if err := temporary.Chmod(mode); err != nil {
		return err
	}
	if _, err := temporary.Write(pretty.Pretty(data)); err != nil {
		return err
	}
	if err := temporary.Sync(); err != nil {
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, target); err != nil {
		return err
	}
	directory, err := os.Open(filepath.Dir(target))
	if err != nil {
		return err
	}
	defer directory.Close()
	return directory.Sync()
}

// Save validates and replaces the whole document under the same cross-process writer lock.
func Save(data []byte, path string) bool {
	return withConfigWrite(path, func(target string) error { return writeConfigAtomic(target, data) }) == nil
}

func updateConfig(values map[string]interface{}) bool {
	err := withConfigWrite("", func(target string) error {
		data, err := os.ReadFile(target)
		if err != nil {
			return err
		}
		if err := validateConfigJSON(data); err != nil {
			return err
		}
		for key, value := range values {
			data, err = sjson.SetBytes(data, key, value)
			if err != nil {
				return err
			}
		}
		return writeConfigAtomic(target, data)
	})
	return err == nil
}

func WriteMysql(mysql *Mysql) bool {
	if mysql == nil {
		return false
	}
	copy := *mysql
	copy.Enabled = true
	return updateConfig(map[string]interface{}{"mysql": copy})
}
func WriteTls(cert, key, domain string) bool {
	return updateConfig(map[string]interface{}{"ssl.cert": cert, "ssl.key": key, "ssl.sni": domain})
}
func WriteDomain(domain string) bool   { return updateConfig(map[string]interface{}{"ssl.sni": domain}) }
func WritePassword(pass []string) bool { return updateConfig(map[string]interface{}{"password": pass}) }
func WritePort(port int) bool {
	if port < 1 || port > 65535 {
		return false
	}
	return updateConfig(map[string]interface{}{"local_port": port})
}
func WriteLogLevel(level int) bool { return updateConfig(map[string]interface{}{"log_level": level}) }
func WriteH2Profile() bool {
	return updateConfig(map[string]interface{}{
		"ssl.alpn": []string{"h2", "http/1.1"}, "ssl.alpn_port_override.h2": 81,
		"tcp.no_delay": true, "tcp.keep_alive": true,
		"mux": Mux{Enabled: false, Concurrency: 8, IdleTimeout: 60},
		"api": API{Enabled: true, APIAddr: "127.0.0.1", APIPort: 10000, SSL: APISSL{Enabled: false}},
	})
}
