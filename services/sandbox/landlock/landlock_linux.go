//go:build linux

package landlock

import (
	"fmt"
	"os"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Rights by ABI version (Linux UAPI <linux/landlock.h>). Rights newer than ABI 6 are not
// handled, so they stay unrestricted by this layer (stated in docs/security/sandbox.md).
const (
	fsV1 = unix.LANDLOCK_ACCESS_FS_EXECUTE | unix.LANDLOCK_ACCESS_FS_WRITE_FILE | unix.LANDLOCK_ACCESS_FS_READ_FILE |
		unix.LANDLOCK_ACCESS_FS_READ_DIR | unix.LANDLOCK_ACCESS_FS_REMOVE_DIR | unix.LANDLOCK_ACCESS_FS_REMOVE_FILE |
		unix.LANDLOCK_ACCESS_FS_MAKE_CHAR | unix.LANDLOCK_ACCESS_FS_MAKE_DIR | unix.LANDLOCK_ACCESS_FS_MAKE_REG |
		unix.LANDLOCK_ACCESS_FS_MAKE_SOCK | unix.LANDLOCK_ACCESS_FS_MAKE_FIFO | unix.LANDLOCK_ACCESS_FS_MAKE_BLOCK |
		unix.LANDLOCK_ACCESS_FS_MAKE_SYM
	fileRights = unix.LANDLOCK_ACCESS_FS_EXECUTE | unix.LANDLOCK_ACCESS_FS_WRITE_FILE | unix.LANDLOCK_ACCESS_FS_READ_FILE |
		unix.LANDLOCK_ACCESS_FS_TRUNCATE | unix.LANDLOCK_ACCESS_FS_IOCTL_DEV
	readExec = unix.LANDLOCK_ACCESS_FS_EXECUTE | unix.LANDLOCK_ACCESS_FS_READ_FILE | unix.LANDLOCK_ACCESS_FS_READ_DIR
)

// ABI returns the kernel's Landlock ABI version, or an error if Landlock is unavailable.
func ABI() (int, error) {
	v, _, e := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, 0, 0, unix.LANDLOCK_CREATE_RULESET_VERSION)
	if e != 0 {
		return 0, fmt.Errorf("landlock unavailable: %w", e)
	}
	return int(v), nil
}

func handledFS(abi int) uint64 {
	h := uint64(fsV1)
	if abi >= 2 {
		h |= unix.LANDLOCK_ACCESS_FS_REFER
	}
	if abi >= 3 {
		h |= unix.LANDLOCK_ACCESS_FS_TRUNCATE
	}
	if abi >= 5 {
		h |= unix.LANDLOCK_ACCESS_FS_IOCTL_DEV
	}
	return h
}

// Rule grants access beneath Path. Write implies read.
type Rule struct {
	Path  string
	Write bool
}

// Report says which Landlock layers were applied.
type Report struct {
	ABI    int
	FS     bool
	TCP    bool // ABI >= 4: all TCP bind/connect denied
	Scoped bool // ABI >= 6: abstract Unix sockets and signals outside the domain denied
}

// RestrictSelf restricts the calling thread (and what it execs) to rules. The caller must
// have called runtime.LockOSThread and must exec right after. It fails closed: if the kernel
// has no Landlock it returns an error instead of running unrestricted.
func RestrictSelf(rules []Rule, minABI int) (Report, error) {
	abi, err := ABI()
	if err != nil {
		return Report{}, err
	}
	if abi < minABI {
		return Report{ABI: abi}, fmt.Errorf("landlock ABI %d is below the required %d (TCP rules need 4)", abi, minABI)
	}
	rep := Report{ABI: abi, FS: true}
	handled := handledFS(abi)
	attr := unix.LandlockRulesetAttr{Handled_access_fs: handled}
	if abi >= 4 {
		attr.Handled_access_net = unix.LANDLOCK_ACCESS_NET_BIND_TCP | unix.LANDLOCK_ACCESS_NET_CONNECT_TCP
		rep.TCP = true
	}
	if abi >= 6 {
		attr.Scoped = unix.LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET | unix.LANDLOCK_SCOPE_SIGNAL
		rep.Scoped = true
	}
	// The struct size tells the kernel which fields we use; older ABIs reject unknown ones.
	size := unsafe.Sizeof(attr.Handled_access_fs)
	switch {
	case abi >= 6:
		size = 3 * 8
	case abi >= 4:
		size = 2 * 8
	}
	fd, _, e := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, uintptr(unsafe.Pointer(&attr)), size, 0)
	if e != 0 {
		return rep, fmt.Errorf("landlock_create_ruleset: %w", e)
	}
	defer unix.Close(int(fd))

	for _, r := range rules {
		want := uint64(readExec)
		if r.Write {
			want = handled
		}
		f, err := os.OpenFile(r.Path, unix.O_PATH|unix.O_CLOEXEC, 0)
		if err != nil {
			return rep, fmt.Errorf("landlock rule %s: %w", r.Path, err)
		}
		fi, err := f.Stat()
		if err != nil {
			f.Close()
			return rep, err
		}
		if !fi.IsDir() {
			want &= fileRights
		}
		pb := unix.LandlockPathBeneathAttr{Allowed_access: want & handled, Parent_fd: int32(f.Fd())}
		_, _, e := unix.Syscall6(unix.SYS_LANDLOCK_ADD_RULE, fd, unix.LANDLOCK_RULE_PATH_BENEATH, uintptr(unsafe.Pointer(&pb)), 0, 0, 0)
		f.Close()
		if e != 0 {
			return rep, fmt.Errorf("landlock_add_rule %s: %w", r.Path, e)
		}
	}
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return rep, fmt.Errorf("no_new_privs: %w", err)
	}
	if _, _, e := unix.Syscall(unix.SYS_LANDLOCK_RESTRICT_SELF, fd, 0, 0); e != 0 {
		return rep, fmt.Errorf("landlock_restrict_self: %w", e)
	}
	return rep, nil
}
