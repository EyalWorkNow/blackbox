//go:build !unix

package anchorwire

import (
	"errors"
	"io/fs"
	"os"
)

// Non-unix hosts: refuse symlinks via Lstat; ownership is not checked (the
// control plane runs on Linux; this keeps the package building elsewhere).
func openNoFollow(path string) (*os.File, error) {
	if st, err := os.Lstat(path); err != nil {
		return nil, err
	} else if st.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("symlink refused")
	}
	return os.Open(path)
}

func ownedBySelf(fs.FileInfo) bool { return true }
