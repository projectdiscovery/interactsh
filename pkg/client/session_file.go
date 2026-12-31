package client

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

const sessionFileMode os.FileMode = 0o600

// writeFileAtomic replaces filename with data through a temporary file and a
// rename, so a failed write leaves the previous file intact. It follows a
// symlink and keeps the link.
//
// It writes in place, as a plain write does, when filename exists but is not a
// regular file (a FIFO, a device) or is a dangling symlink, which gets its
// target created; when the temporary file is refused, as in a read-only
// directory; and when the rename fails, as for a bind-mounted file (EBUSY). Any
// other failure to create the temporary file is an error, since truncating the
// file after a full disk would lose it.
func writeFileAtomic(filename string, data []byte) error {
	resolved, err := filepath.EvalSymlinks(filename)
	if err == nil {
		filename = resolved
	}

	if !isReplaceable(filename) {
		return writeInPlace(filename, data)
	}

	// CreateTemp creates the file with mode 0600.
	tmp, err := os.CreateTemp(filepath.Dir(filename), filepath.Base(filename)+".tmp*")
	if errors.Is(err, fs.ErrPermission) || errors.Is(err, syscall.EROFS) {
		return writeInPlace(filename, data)
	}

	if err != nil {
		return fmt.Errorf("write session file: %w", err)
	}

	err = writeAndClose(tmp, data)
	if err != nil {
		_ = os.Remove(tmp.Name())

		return err
	}

	err = os.Rename(tmp.Name(), filename)
	if err != nil {
		_ = os.Remove(tmp.Name())

		return writeInPlace(filename, data)
	}

	return nil
}

// isReplaceable reports whether path is missing or a regular file.
func isReplaceable(path string) bool {
	info, err := os.Lstat(path)
	if err != nil {
		return errors.Is(err, fs.ErrNotExist)
	}

	return info.Mode().IsRegular()
}

// writeAndClose writes data to tmp, syncs and closes it. Without the sync a
// crash can leave a renamed but empty file.
func writeAndClose(tmp *os.File, data []byte) error {
	_, err := tmp.Write(data)
	if err == nil {
		err = tmp.Sync()
	}

	closeErr := tmp.Close()
	if err == nil {
		err = closeErr
	}

	if err != nil {
		return fmt.Errorf("write session file: %w", err)
	}

	return nil
}

func writeInPlace(filename string, data []byte) error {
	err := os.WriteFile(filename, data, sessionFileMode)
	if err != nil {
		return fmt.Errorf("write session file: %w", err)
	}

	return nil
}
