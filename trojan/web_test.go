package trojan

import (
	"os"
	"path/filepath"
	"testing"
)

func TestShareEndpointUsesExplicitPublicPortWithoutChangingListener(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(`{"local_port":1443,"ssl":{"sni":"audit.invalid"}}`), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TROJAN_CONFIG_PATH", path)
	old, present := os.LookupEnv("TROJAN_PUBLIC_PORT")
	_ = os.Unsetenv("TROJAN_PUBLIC_PORT")
	t.Cleanup(func() {
		if present {
			_ = os.Setenv("TROJAN_PUBLIC_PORT", old)
		} else {
			_ = os.Unsetenv("TROJAN_PUBLIC_PORT")
		}
	})
	host, port, err := GetDomainAndPort()
	if err != nil || host != "audit.invalid" || port != 1443 {
		t.Fatalf("legacy endpoint: %s %d %v", host, port, err)
	}
	t.Setenv("TROJAN_PUBLIC_PORT", "443")
	_, port, err = GetDomainAndPort()
	if err != nil || port != 443 {
		t.Fatalf("public override failed: %d %v", port, err)
	}
	data, _ := os.ReadFile(path)
	if string(data) != `{"local_port":1443,"ssl":{"sni":"audit.invalid"}}` {
		t.Fatal("share override changed listener configuration")
	}
	for _, value := range []string{"", "0", "65536", "-1", "443x"} {
		t.Setenv("TROJAN_PUBLIC_PORT", value)
		if _, _, err := GetDomainAndPort(); err == nil {
			t.Fatalf("invalid override accepted: %q", value)
		}
	}
}
