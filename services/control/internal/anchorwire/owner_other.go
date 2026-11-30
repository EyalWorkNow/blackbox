//go:build !unix

package anchorwire

import "errors"

// The rollback anchor's secret-file checks (O_NOFOLLOW, owner, mode bits) are
// Unix semantics; the anchor services run on Linux/macOS only. On other
// systems every secret file is refused, so anchor configuration fails closed.
func readSecretFile(string) ([]byte, error) {
	return nil, errors.New("rollback anchor secret files are unsupported on this OS (Linux/macOS only)")
}
