package policy

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadPolicy(t *testing.T) {
	example, err := os.ReadFile("../../policy.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "policy.yaml")
	if err = os.WriteFile(path, example, 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.Chmod(path, 0666); err != nil {
		t.Fatal(err)
	}
	if _, err = Load(path, false); err == nil {
		t.Fatal("accepted world-writable policy")
	}
	c, err := Load(path, true)
	if err != nil {
		t.Fatal(err)
	}
	if !c.AllowsPeer(10000, 10000) || c.AllowsPeer(10001, 10000) || c.AllowsPeer(10000, 10001) {
		t.Fatal("peer UID and GID must both match")
	}
	link := path + ".link"
	if err = os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err = Load(link, true); err == nil {
		t.Fatal("followed symlink")
	}
}

func TestInvalidPolicyFailsAtStartup(t *testing.T) {
	for _, extra := range []string{
		`"tier1_allowed_units":["x..y.service"]`, `"tier1_container_label":"unscoped"`,
		`"tier1_preset_scripts":{"p":{"path":"/opt/p","allowed_args_regex":"[" ,"timeout_sec":1}}`,
		`"tier1_preset_scripts":{"p":{"path":"/opt/p","allowed_args_regex":"x"}}`,
		`"tier1_preset_scripts":{"p":{"path":"../p","allowed_args_regex":"x","timeout_sec":2}}`,
		`"proxy_reload_command":["/bin/bash","-c","test"]`, `"extra":true`,
		`"allowed_peer_uids":[2]`, `"allowed_peer_gids":[null]`, `"TIER1_ALLOWED_UNITS":[]`,
	} {
		if _, err := Parse([]byte(`{"allowed_peer_uids":[1],"allowed_peer_gids":[1],` + extra + `}`)); err == nil {
			t.Errorf("accepted %s", extra)
		}
	}
	for _, p := range []string{`{"allowed_peer_uids":[null],"allowed_peer_gids":[1]}`, `{"allowed_peer_uids":[1]}`, `{}{}`} {
		if _, err := Parse([]byte(p)); err == nil {
			t.Errorf("accepted %s", p)
		}
	}
}
