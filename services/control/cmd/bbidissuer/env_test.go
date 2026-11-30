package main

import "testing"

func TestDevOrTestIsFailSafe(t *testing.T) {
	for v, want := range map[string]bool{"dev": true, "test": true, "": false, "prod": false, "production": false, "Dev": false, "staging": false} {
		if got := devOrTest(v); got != want {
			t.Errorf("devOrTest(%q) = %v, want %v", v, got, want)
		}
	}
}
