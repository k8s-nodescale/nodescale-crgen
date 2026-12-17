package crgen

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Host reads a guest filesystem rooted at Root (normally /host inside a
// `kubectl debug node/<worker>` pod). /proc and /sys are runtime filesystems:
// when Root is the default /host and the host-root bind does not expose them,
// they fall back to the debug container's own /proc and /sys, which share the
// host kernel and (with hostPID) the host mount namespace.
type Host struct {
	Root            string
	FallbackRuntime bool
}

func NewHost(root string) Host {
	clean := filepath.Clean(root)
	return Host{Root: clean, FallbackRuntime: clean == "/host"}
}

func (h Host) DataPath(rel string) string {
	return filepath.Join(h.Root, strings.TrimPrefix(rel, "/"))
}

// resolveData resolves a path inside the host root, treating absolute symlink
// targets as relative to the host root rather than to the debug container's
// root. Guest files such as /var/lib/cloud/instance are absolute symlinks
// (/var/lib/cloud/instances/<id>); following them with the container's root
// would look in the debug image, not on the host.
func (h Host) resolveData(rel string) (string, error) {
	cleanRel := filepath.Clean("/" + strings.TrimPrefix(rel, "/"))
	target := strings.TrimPrefix(cleanRel, "/")
	if target == "." {
		target = ""
	}
	if target == ".." || strings.HasPrefix(target, ".."+string(os.PathSeparator)) {
		return "", fmt.Errorf("path %q escapes host root", rel)
	}
	rootAbs, err := filepath.Abs(h.Root)
	if err != nil {
		return "", err
	}
	for depth := 0; depth < 64; depth++ {
		var parts []string
		if target != "" {
			parts = strings.Split(target, string(os.PathSeparator))
		}
		cur := rootAbs
		resolvedSymlink := false
		for i, part := range parts {
			if part == "" || part == "." {
				continue
			}
			if part == ".." {
				return "", fmt.Errorf("path %q escapes host root", rel)
			}
			cur = filepath.Join(cur, part)
			fi, err := os.Lstat(cur)
			if err != nil {
				return "", err
			}
			if fi.Mode()&os.ModeSymlink == 0 {
				continue
			}
			link, err := os.Readlink(cur)
			if err != nil {
				return "", err
			}
			rest := filepath.Join(parts[i+1:]...)
			var next string
			if filepath.IsAbs(link) {
				next = filepath.Join(strings.TrimPrefix(filepath.Clean(link), "/"), rest)
			} else {
				parent := strings.Join(parts[:i], string(os.PathSeparator))
				next = filepath.Join(parent, link, rest)
			}
			next = filepath.Clean(next)
			if next == "." {
				next = ""
			}
			if next == ".." || strings.HasPrefix(next, ".."+string(os.PathSeparator)) {
				return "", fmt.Errorf("symlink %q in %q escapes host root", link, rel)
			}
			target = next
			resolvedSymlink = true
			break
		}
		if resolvedSymlink {
			continue
		}
		if cur == rootAbs {
			return rootAbs, nil
		}
		return cur, nil
	}
	return "", fmt.Errorf("too many symlinks resolving %q", rel)
}

// DataDir returns a directory path under the host root with symlinks resolved
// inside the host root. If resolution fails (for example the directory is
// missing), it returns the plain joined path so callers still see IsNotExist.
func (h Host) DataDir(rel string) string {
	if p, err := h.resolveData(rel); err == nil {
		return p
	}
	return h.DataPath(rel)
}

func (h Host) ReadData(rel string) ([]byte, error) {
	p, err := h.resolveData(rel)
	if err != nil {
		return nil, err
	}
	return os.ReadFile(p)
}

func (h Host) ReadDataOptional(rel string) ([]byte, bool, error) {
	p, err := h.resolveData(rel)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, false, nil
		}
		return nil, false, err
	}
	b, err := os.ReadFile(p)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, false, nil
		}
		return nil, false, err
	}
	return b, true, nil
}

func (h Host) runtimePath(rel string) string {
	rel = strings.TrimPrefix(rel, "/")
	p := filepath.Join(h.Root, rel)
	if _, err := os.Stat(p); err == nil {
		return p
	}
	if h.FallbackRuntime {
		live := filepath.Join("/", rel)
		if _, err := os.Stat(live); err == nil {
			return live
		}
	}
	return p
}

func (h Host) ReadRuntime(rel string) ([]byte, error) {
	rel = strings.TrimPrefix(rel, "/")
	candidates := []string{filepath.Join(h.Root, rel)}
	if h.FallbackRuntime {
		candidates = append(candidates, filepath.Join("/", rel))
	}
	var lastErr error
	for _, p := range candidates {
		b, err := os.ReadFile(p)
		if err == nil && len(b) > 0 {
			return b, nil
		}
		if err == nil {
			lastErr = fmt.Errorf("%s is empty", p)
			continue
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = os.ErrNotExist
	}
	return nil, lastErr
}

func (h Host) RuntimeDir(rel string) string {
	return h.runtimePath(rel)
}
