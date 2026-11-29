//go:build windows

package sandbox

import "io/fs"

// ownedByMe is not implemented on Windows: no Windows backend exists (ADR-0012).
func ownedByMe(fs.FileInfo, bool) error { return nil }
