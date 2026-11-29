//go:build !windows

package sandbox

import (
	"fmt"
	"io/fs"
	"os"
	"syscall"
)

func ownedByMe(fi fs.FileInfo) error {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("cannot read owner")
	}
	if int(st.Uid) != os.Getuid() {
		return fmt.Errorf("owned by uid %d, not the launcher's uid %d", st.Uid, os.Getuid())
	}
	return nil
}
