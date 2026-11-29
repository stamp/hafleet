// Package hostfs reads files from the host's root file system mounted at a
// prefix such as /host.
//
// Absolute symlinks on the host (for example /var/run -> /run) must resolve
// inside the mount, not inside the agent container. FS resolves every path
// component itself so that such links stay within Root.
package hostfs

import (
	"errors"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// ErrTooManyLinks is returned for symlink loops.
var ErrTooManyLinks = errors.New("too many levels of symbolic links")

const maxLinks = 40

// FS is a view of the host file system rooted at Root.
type FS struct {
	Root string
}

// New returns an FS for root ("/" when the agent runs directly on the host).
func New(root string) FS { return FS{Root: filepath.Clean(root)} }

// Resolve returns the path inside the agent's file system that the host
// path p refers to, following symlinks relative to Root. The final path may
// not exist.
func (h FS) Resolve(p string) (string, error) {
	pending := splitPath(p)
	var resolved []string
	links := 0
	for len(pending) > 0 {
		name := pending[0]
		pending = pending[1:]
		switch name {
		case ".":
			continue
		case "..":
			if len(resolved) > 0 {
				resolved = resolved[:len(resolved)-1]
			}
			continue
		}
		candidate := append(append([]string{}, resolved...), name)
		full := filepath.Join(h.Root, filepath.Join(candidate...))
		fi, err := os.Lstat(full)
		if errors.Is(err, fs.ErrNotExist) {
			// The rest cannot contain links; keep it as is.
			resolved = append(candidate, pending...)
			pending = nil
			break
		}
		if err != nil {
			return "", err
		}
		if fi.Mode()&fs.ModeSymlink == 0 {
			resolved = candidate
			continue
		}
		links++
		if links > maxLinks {
			return "", &fs.PathError{Op: "resolve", Path: p, Err: ErrTooManyLinks}
		}
		target, err := os.Readlink(full)
		if err != nil {
			return "", err
		}
		if path.IsAbs(target) {
			resolved = nil
		}
		pending = append(splitPath(target), pending...)
	}
	return filepath.Join(h.Root, filepath.Join(resolved...)), nil
}

func splitPath(p string) []string {
	var out []string
	for _, part := range strings.Split(p, "/") {
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}

// ReadFile reads the host file p.
func (h FS) ReadFile(p string) ([]byte, error) {
	r, err := h.Resolve(p)
	if err != nil {
		return nil, err
	}
	return os.ReadFile(r)
}

// Open opens the host file p.
func (h FS) Open(p string) (*os.File, error) {
	r, err := h.Resolve(p)
	if err != nil {
		return nil, err
	}
	return os.Open(r)
}

// Stat stats the host file p, following symlinks within Root.
func (h FS) Stat(p string) (fs.FileInfo, error) {
	r, err := h.Resolve(p)
	if err != nil {
		return nil, err
	}
	return os.Stat(r)
}

// Exists reports whether the host path exists.
func (h FS) Exists(p string) bool {
	_, err := h.Stat(p)
	return err == nil
}

// ReadDir lists the host directory p.
func (h FS) ReadDir(p string) ([]fs.DirEntry, error) {
	r, err := h.Resolve(p)
	if err != nil {
		return nil, err
	}
	return os.ReadDir(r)
}

// LinkTarget returns the raw target of the host symlink p (not resolved).
// It is used to detect systemd units masked with a link to /dev/null.
func (h FS) LinkTarget(p string) (string, error) {
	dir, file := path.Split(path.Clean("/" + p))
	rdir, err := h.Resolve(dir)
	if err != nil {
		return "", err
	}
	return os.Readlink(filepath.Join(rdir, file))
}
