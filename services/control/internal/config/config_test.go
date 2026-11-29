package config

import "testing"

func env(m map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) { v, ok := m[k]; return v, ok }
}

func TestLoad(t *testing.T) {
	cases := []struct {
		name string
		in   map[string]string
		ok   bool
	}{
		{"dev loopback", map[string]string{"BLACKBOX_ENV": "dev", "BLACKBOX_LISTEN_ADDR": "127.0.0.1:8080"}, true},
		{"dev ipv6 loopback", map[string]string{"BLACKBOX_ENV": "dev", "BLACKBOX_LISTEN_ADDR": "[::1]:8080"}, true},
		{"prod any iface", map[string]string{"BLACKBOX_ENV": "prod", "BLACKBOX_LISTEN_ADDR": ":8080"}, true},
		{"missing all", map[string]string{}, false},
		{"missing addr", map[string]string{"BLACKBOX_ENV": "dev"}, false},
		{"blank env", map[string]string{"BLACKBOX_ENV": "  ", "BLACKBOX_LISTEN_ADDR": "127.0.0.1:1"}, false},
		{"unknown env", map[string]string{"BLACKBOX_ENV": "test", "BLACKBOX_LISTEN_ADDR": "127.0.0.1:1"}, false},
		{"dev exposed", map[string]string{"BLACKBOX_ENV": "dev", "BLACKBOX_LISTEN_ADDR": "0.0.0.0:8080"}, false},
		{"dev all ifaces", map[string]string{"BLACKBOX_ENV": "dev", "BLACKBOX_LISTEN_ADDR": ":8080"}, false},
		{"malformed addr", map[string]string{"BLACKBOX_ENV": "prod", "BLACKBOX_LISTEN_ADDR": "8080"}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := Load(env(c.in))
			if (err == nil) != c.ok {
				t.Fatalf("ok=%v err=%v", c.ok, err)
			}
		})
	}
}
