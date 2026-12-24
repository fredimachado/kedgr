// Package realpath follows the links in a path. It exists because Windows has directory junctions, which
// filepath.EvalSymlinks does not follow.
package realpath

// Resolve returns path with every link in it followed. A path that is not there is an fs.ErrNotExist error. A relative
// path can come back absolute on Windows.
func Resolve(path string) (string, error) { return resolve(path) }

// Opened returns the path of what the system opens for path, as Windows itself names it, which can be on another drive
// than path. Use it where path or a link in it has "..": Resolve follows a link in front of a "..", and Windows removes
// the two as text. Outside Windows it is filepath.EvalSymlinks.
func Opened(path string) (string, error) { return opened(path) }
