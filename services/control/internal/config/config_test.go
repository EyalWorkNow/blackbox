package config

import "testing"

func env(m map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) { v, ok := m[k]; return v, ok }
}

func TestLoad(t *testing.T) {
	cases := []struct {
		name, env, addr string
		ok              bool
	}{
		{"dev loopback v4", "dev", "127.0.0.1:8080", true},
		{"dev loopback v4 other", "dev", "127.0.0.2:8080", true},
		{"dev loopback v6", "dev", "[::1]:8080", true},
		{"dev v4-mapped loopback", "dev", "[::ffff:127.0.0.1]:8080", true},
		{"prod all ifaces", "prod", ":8080", true},
		{"staging ip", "staging", "10.0.0.5:8443", true},
		{"dev 0.0.0.0", "dev", "0.0.0.0:8080", false},
		{"dev all ifaces", "dev", ":8080", false},
		{"dev hostname localhost", "dev", "localhost:8080", false},
		{"prod hostname", "prod", "example.com:8080", false},
		{"dev public ip", "dev", "8.8.8.8:8080", false},
		{"empty port", "dev", "127.0.0.1:", false},
		{"non-numeric port", "dev", "127.0.0.1:abc", false},
		{"port zero", "prod", ":0", false},
		{"port too big", "prod", ":99999", false},
		{"no port", "prod", "8080", false},
		{"unknown env", "test", "127.0.0.1:1", false},
		{"blank env", "  ", "127.0.0.1:1", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := Load(env(map[string]string{"BLACKBOX_ENV": c.env, "BLACKBOX_LISTEN_ADDR": c.addr}))
			if (err == nil) != c.ok {
				t.Fatalf("ok=%v err=%v", c.ok, err)
			}
		})
	}
	if _, err := Load(env(map[string]string{})); err == nil {
		t.Fatal("empty environment must fail")
	}
	if _, err := Load(env(map[string]string{"BLACKBOX_ENV": "dev"})); err == nil {
		t.Fatal("missing addr must fail")
	}
}
