//go:build !linux

package trivyscan

import "os"

func lockScannerDir(dir string) (*os.File, error) { return nil, nil }
