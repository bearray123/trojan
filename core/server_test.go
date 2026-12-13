package core

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
)

func configFixture(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(`{"local_port":1443,"ssl":{"sni":"audit.invalid"},"unknown":{"keep":true}}`), 0640); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TROJAN_CONFIG_PATH", path)
	return path
}
func TestConfigurationRejectsInvalidWithoutOverwriting(t *testing.T) {
	path := configFixture(t)
	if Save([]byte(`not json`), "") {
		t.Fatal("invalid replacement accepted")
	}
	if err := os.WriteFile(path, []byte(`{"truncated":`), 0640); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(path)
	if WriteDomain("replacement.invalid") {
		t.Fatal("corrupt document overwritten")
	}
	after, _ := os.ReadFile(path)
	if string(before) != string(after) {
		t.Fatal("corrupt input was replaced")
	}
	if config, err := GetConfig(); err == nil || config != nil {
		t.Fatal("configuration error not returned")
	}
	if mysql, err := GetMysql(); err == nil || mysql != nil {
		t.Fatal("database getter swallowed configuration error")
	}
}
func TestConfigurationConcurrentUpdatesPreserveFieldsPermissionsAndSymlink(t *testing.T) {
	path := configFixture(t)
	link := filepath.Join(filepath.Dir(path), "config-link.json")
	if err := os.Symlink("config.json", link); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TROJAN_CONFIG_PATH", link)
	var wg sync.WaitGroup
	errs := make(chan error, 32)
	for i := 0; i < 24; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if !updateConfig(map[string]interface{}{fmt.Sprintf("concurrent.field%d", i): i}) {
				errs <- fmt.Errorf("update %d failed", i)
			}
		}(i)
	}
	for i := 0; i < 24; i++ {
		if _, err := GetConfig(); err != nil {
			t.Fatal(err)
		}
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(path)
	var object map[string]interface{}
	if err := json.Unmarshal(data, &object); err != nil {
		t.Fatal(err)
	}
	if len(object["concurrent"].(map[string]interface{})) != 24 || object["unknown"].(map[string]interface{})["keep"] != true {
		t.Fatal("transaction lost fields")
	}
	info, _ := os.Stat(path)
	if info.Mode().Perm() != 0640 {
		t.Fatal("configuration permissions changed")
	}
	info, _ = os.Lstat(link)
	if info.Mode()&os.ModeSymlink == 0 {
		t.Fatal("symlink replaced instead of target")
	}
}
func TestConfigChildWriter(t *testing.T) {
	key := os.Getenv("TROJAN_CONFIG_CHILD_FIELD")
	if key == "" {
		return
	}
	if !updateConfig(map[string]interface{}{"process." + key: true}) {
		os.Exit(2)
	}
	os.Exit(0)
}
func TestConfigurationSerializesSeparateProcesses(t *testing.T) {
	path := configFixture(t)
	var children []*exec.Cmd
	for i := 0; i < 4; i++ {
		cmd := exec.Command(os.Args[0], "-test.run=^TestConfigChildWriter$")
		cmd.Env = append(os.Environ(), fmt.Sprintf("TROJAN_CONFIG_CHILD_FIELD=f%d", i))
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		children = append(children, cmd)
	}
	for _, cmd := range children {
		if err := cmd.Wait(); err != nil {
			t.Fatal(err)
		}
	}
	data, _ := os.ReadFile(path)
	var object map[string]interface{}
	_ = json.Unmarshal(data, &object)
	if len(object["process"].(map[string]interface{})) != 4 {
		t.Fatal("cross-process update lost")
	}
}
func TestConfigurationWriteFailurePreservesOriginal(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Fatal("this regression must run without root privileges")
	}
	path := configFixture(t)
	before, _ := os.ReadFile(path)
	dir := filepath.Dir(path)
	if err := os.Chmod(dir, 0500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0700) })
	if WriteDomain("must-not-write.invalid") {
		t.Fatal("write unexpectedly succeeded")
	}
	after, _ := os.ReadFile(path)
	if string(after) != string(before) {
		t.Fatal("failed write changed configuration")
	}
}
