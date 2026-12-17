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

func (h Host) ReadData(rel string) ([]byte, error) {
	return os.ReadFile(h.DataPath(rel))
}

func (h Host) ReadDataOptional(rel string) ([]byte, bool, error) {
	b, err := os.ReadFile(h.DataPath(rel))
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
