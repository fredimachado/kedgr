// Package realpath follows the links in a path. It exists because Windows has directory junctions, which
// filepath.EvalSymlinks does not follow.
package realpath

// Resolve returns path with every link in it followed. A path that is not there is an fs.ErrNotExist error. A relative
// path can come back absolute on Windows.
func Resolve(path string) (string, error) { return resolve(path) }
