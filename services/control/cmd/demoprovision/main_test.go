package main

import "testing"

// TestDevLoopback: demoprovision refuses any environment but dev/test and any non-loopback database.
func TestDevLoopback(t *testing.T) {
	for _, c := range []struct {
		env, addr string
		ok        bool
	}{
		{"dev", "127.0.0.1:19003", true}, {"test", "[::1]:5432", true},
		{"prod", "127.0.0.1:19003", false}, {"", "127.0.0.1:19003", false}, {"staging", "127.0.0.1:1", false},
		{"dev", "10.0.0.5:5432", false}, {"dev", "localhost:19003", true}, {"dev", "localhost.example.com:5432", false}, {"dev", "127.0.0.1.nip.io:5432", false}, {"dev", "db.example.com:5432", false}, {"dev", "127.0.0.1", false},
	} {
		if err := devLoopback(c.env, c.addr); (err == nil) != c.ok {
			t.Errorf("devLoopback(%q, %q) = %v, want ok=%v", c.env, c.addr, err, c.ok)
		}
	}
}
