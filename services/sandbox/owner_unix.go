//go:build !windows

package sandbox

import (
	"fmt"
	"io/fs"
	"os"
	"syscall"
)

// ownedByMe checks the owner is the launcher's uid (or root, when orRoot is set).
func ownedByMe(fi fs.FileInfo, orRoot bool) error {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("cannot read owner")
	}
	if int(st.Uid) != os.Getuid() && !(orRoot && st.Uid == 0) {
		return fmt.Errorf("owned by uid %d, not the launcher's uid %d", st.Uid, os.Getuid())
	}
	return nil
}
