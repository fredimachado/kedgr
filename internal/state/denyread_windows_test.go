package state

import (
	"os"
	"sync"
	"testing"

	"golang.org/x/sys/windows"
)

// denyRead keeps the file at path from being opened until allow is called or the test ends: it holds a handle that shares
// no access. It skips the test when this process can open the file anyway, because os.Open requests backup access and
// Windows then ignores the missing share for a process with the backup privilege, as in an elevated Git Bash.
func denyRead(t *testing.T, path string) (allow func()) {
	t.Helper()
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		t.Fatal(err)
	}
	handle, err := windows.CreateFile(name, windows.GENERIC_READ, 0, nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		t.Fatal(err)
	}
	allow = sync.OnceFunc(func() {
		if err := windows.CloseHandle(handle); err != nil {
			t.Error(err)
		}
	})
	t.Cleanup(allow)
	if f, err := os.Open(path); err == nil {
		f.Close()
		t.Skip("a process with the backup privilege can open a file that another handle does not share")
	}
	return allow
}
