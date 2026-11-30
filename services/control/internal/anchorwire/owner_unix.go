//go:build unix

package anchorwire

import (
	"fmt"
	"io"
	"io/fs"
	"os"
	"syscall"
)

func openNoFollow(path string) (*os.File, error) {
	// O_NONBLOCK: a FIFO planted at the path must be refused (not regular), not hang the open.
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
}

func ownedBySelf(st fs.FileInfo) bool {
	s, ok := st.Sys().(*syscall.Stat_t)
	return ok && int(s.Uid) == os.Geteuid()
}

// readSecretFile reads a secret file opened once without following symlinks;
// the opened file must be a regular file owned by this process's user with no
// group/other permission bits.
func readSecretFile(path string) ([]byte, error) {
	f, err := openNoFollow(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	switch {
	case !st.Mode().IsRegular():
		return nil, fmt.Errorf("%s is not a regular file", path)
	case st.Mode().Perm()&0o077 != 0:
		return nil, fmt.Errorf("%s is readable by group/others (mode %o); chmod 600", path, st.Mode().Perm())
	case !ownedBySelf(st):
		return nil, fmt.Errorf("%s is not owned by this process's user", path)
	}
	return io.ReadAll(io.LimitReader(f, 64<<10))
}
