package policy

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// CheckHostDir requires a private final directory and trusted ancestors so a
// socket peer cannot swap a checked path. Allow sticky /tmp as an ancestor.
func CheckHostDir(path string, owner int) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return fmt.Errorf("expected a clean absolute directory: %q", path)
	}
	for dir := path; ; dir = filepath.Dir(dir) {
		st, err := os.Lstat(dir)
		if err != nil {
			return err
		}
		uid := int(st.Sys().(*syscall.Stat_t).Uid)
		if !st.IsDir() || (uid != owner && uid != 0) ||
			(st.Mode().Perm()&0022 != 0 && !(dir != path && uid == 0 && st.Mode()&os.ModeSticky != 0)) {
			return fmt.Errorf("untrusted directory %q", dir)
		}
		if dir == "/" {
			return nil
		}
	}
}
