package realpath

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

// resolve keeps the answer of filepath.EvalSymlinks where it has one, so a path on a mapped or subst drive stays on that
// drive. Go does not take a junction for a link: EvalSymlinks fails on one in the middle of a path and returns one at the
// end as it is. Windows is asked for both.
func resolve(path string) (string, error) {
	resolved, err := filepath.EvalSymlinks(path)
	if err == nil && !endsInJunction(resolved) {
		return resolved, nil
	}
	return finalPath(path)
}

func endsInJunction(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.Mode()&fs.ModeIrregular != 0
}

// finalPath is the path of what Windows opens for path.
func finalPath(path string) (string, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return "", &fs.PathError{Op: "open", Path: path, Err: err}
	}
	// No access rights, so another program's hold on the file does not matter. The backup flag opens folders.
	const share = windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE | windows.FILE_SHARE_DELETE
	handle, err := windows.CreateFile(name, 0, share, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return "", &fs.PathError{Op: "open", Path: path, Err: err}
	}
	defer windows.CloseHandle(handle) //nolint:errcheck // Nothing was written through the handle.
	buf := make([]uint16, windows.MAX_PATH)
	for {
		n, err := windows.GetFinalPathNameByHandle(handle, &buf[0], uint32(len(buf)), 0)
		if err != nil {
			return "", &fs.PathError{Op: "resolve", Path: path, Err: err}
		}
		// A larger n is the size the buffer needs.
		if int(n) < len(buf) {
			return withoutDevicePrefix(windows.UTF16ToString(buf[:n])), nil
		}
		buf = make([]uint16, n)
	}
}

// withoutDevicePrefix writes a path from GetFinalPathNameByHandle the usual way.
func withoutDevicePrefix(path string) string {
	if share, ok := strings.CutPrefix(path, `\\?\UNC\`); ok {
		return `\\` + share
	}
	return strings.TrimPrefix(path, `\\?\`)
}
