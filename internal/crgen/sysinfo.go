package crgen

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

const bytesPerGiB = int64(1024 * 1024 * 1024)

func ReadMemoryMB(h Host) (int32, error) {
	raw, err := h.ReadRuntime("proc/meminfo")
	if err != nil {
		return 0, fmt.Errorf("read /proc/meminfo: %w", err)
	}
	var memKiB int64
	found := false
	for _, line := range strings.Split(string(raw), "\n") {
		if !strings.HasPrefix(line, "MemTotal:") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			break
		}
		v, err := strconv.ParseInt(fields[1], 10, 64)
		if err != nil {
			return 0, fmt.Errorf("parse MemTotal from /proc/meminfo: %w", err)
		}
		memKiB = v
		found = true
		break
	}
	if !found || memKiB <= 0 {
		return 0, fmt.Errorf("MemTotal not found in /proc/meminfo")
	}
	// ceil(MemTotalMiB / 1024) * 1024, where MemTotalMiB = memKiB / 1024.
	gibBlocks := (memKiB + 1048576 - 1) / 1048576
	memMB := gibBlocks * 1024
	return int32(memMB), nil
}

func ReadCPUs(h Host) (int32, error) {
	raw, err := h.ReadRuntime("proc/cpuinfo")
	if err == nil {
		count := 0
		for _, line := range strings.Split(string(raw), "\n") {
			t := strings.TrimSpace(line)
			if strings.HasPrefix(t, "processor") {
				if i := strings.IndexByte(t, ':'); i >= 0 {
					count++
				}
			}
		}
		if count > 0 {
			return int32(count), nil
		}
	}
	online, err := h.ReadRuntime("sys/devices/system/cpu/online")
	if err != nil {
		return 0, fmt.Errorf("count CPUs: /proc/cpuinfo and /sys/devices/system/cpu/online unavailable: %w", err)
	}
	onlineStr := strings.TrimSpace(strings.Trim(string(online), "\x00"))
	n, err := parseCPUList(onlineStr)
	if err != nil {
		return 0, fmt.Errorf("parse /sys/devices/system/cpu/online %q: %w", onlineStr, err)
	}
	if n <= 0 {
		return 0, fmt.Errorf("no online CPUs reported in /sys/devices/system/cpu/online")
	}
	return int32(n), nil
}

func parseCPUList(s string) (int, error) {
	if s == "" {
		return 0, nil
	}
	total := 0
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if i := strings.IndexByte(part, '-'); i >= 0 {
			lo, err := strconv.Atoi(part[:i])
			if err != nil {
				return 0, err
			}
			hi, err := strconv.Atoi(part[i+1:])
			if err != nil {
				return 0, err
			}
			if hi < lo {
				return 0, fmt.Errorf("invalid range %q", part)
			}
			total += hi - lo + 1
			continue
		}
		if _, err := strconv.Atoi(part); err != nil {
			return 0, err
		}
		total++
	}
	return total, nil
}

type mountEntry struct {
	MajorMinor string
	MountPoint string
	FSType     string
	Source     string
}

func readMountInfo(h Host) (map[string]mountEntry, error) {
	raw, err := h.ReadRuntime("proc/1/mountinfo")
	if err != nil {
		raw, err = h.ReadRuntime("proc/self/mountinfo")
	}
	if err != nil {
		return nil, fmt.Errorf("read host mountinfo (/proc/1/mountinfo): %w", err)
	}
	out := make(map[string]mountEntry)
	decoder := strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`)
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		sep := strings.Index(line, " - ")
		if sep < 0 {
			continue
		}
		before := strings.Fields(line[:sep])
		after := strings.Fields(line[sep+3:])
		if len(before) < 5 || len(after) < 2 {
			continue
		}
		mp := decoder.Replace(before[4])
		entry := mountEntry{
			MajorMinor: before[2],
			MountPoint: mp,
			FSType:     after[0],
			Source:     after[1],
		}
		if _, exists := out[mp]; !exists {
			out[mp] = entry
		}
	}
	return out, nil
}

type blockResolver struct {
	h     Host
	byDev map[string]string
}

func newBlockResolver(h Host) (*blockResolver, error) {
	r := &blockResolver{h: h, byDev: make(map[string]string)}
	dir := h.RuntimeDir("sys/class/block")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", dir, err)
	}
	for _, e := range entries {
		devPath := filepath.Join(dir, e.Name(), "dev")
		raw, err := os.ReadFile(devPath)
		if err != nil {
			continue
		}
		mm := strings.TrimSpace(string(raw))
		if mm != "" {
			r.byDev[mm] = e.Name()
		}
	}
	return r, nil
}

func (r *blockResolver) nameForMajorMinor(mm string) (string, error) {
	if name, ok := r.byDev[mm]; ok {
		return name, nil
	}
	// Fallback for a sysfs where only /sys/dev/block/<maj:min> is visible.
	link := r.h.RuntimeDir(filepath.Join("sys/dev/block", mm))
	target, err := os.Readlink(link)
	if err == nil && target != "" {
		return filepath.Base(target), nil
	}
	return "", fmt.Errorf("block device %s not found under /sys/class/block", mm)
}

func (r *blockResolver) underlyingDisk(name string) (string, error) {
	seen := make(map[string]bool)
	for {
		if seen[name] {
			return "", fmt.Errorf("block device loop resolving %q", name)
		}
		seen[name] = true
		slavesDir := r.h.RuntimeDir(filepath.Join("sys/class/block", name, "slaves"))
		entries, err := os.ReadDir(slavesDir)
		if err == nil && len(entries) > 0 {
			names := make([]string, 0, len(entries))
			for _, e := range entries {
				names = append(names, e.Name())
			}
			sort.Strings(names)
			name = names[0]
			continue
		}
		return stripPartition(name), nil
	}
}

var (
	nvmePartRe = regexp.MustCompile(`^(nvme\d+n\d+)p\d+$`)
	mmcPartRe  = regexp.MustCompile(`^(mmcblk\d+)p\d+$`)
	hdPartRe   = regexp.MustCompile(`^((?:sd|vd|xvd|hd)[a-z]+)\d+$`)
)

func stripPartition(name string) string {
	if m := nvmePartRe.FindStringSubmatch(name); m != nil {
		return m[1]
	}
	if m := mmcPartRe.FindStringSubmatch(name); m != nil {
		return m[1]
	}
	if m := hdPartRe.FindStringSubmatch(name); m != nil {
		return m[1]
	}
	return name
}

func (r *blockResolver) diskSizeGB(disk string) (int32, error) {
	paths := []string{
		filepath.Join(r.h.RuntimeDir("sys/class/block"), disk, "size"),
		filepath.Join(r.h.RuntimeDir("sys/block"), disk, "size"),
	}
	var lastErr error
	for _, p := range paths {
		raw, err := os.ReadFile(p)
		if err != nil {
			lastErr = err
			continue
		}
		sectors, err := strconv.ParseInt(strings.TrimSpace(string(raw)), 10, 64)
		if err != nil {
			return 0, fmt.Errorf("parse disk size %s: %w", p, err)
		}
		bytes := sectors * 512
		if bytes <= 0 {
			return 0, fmt.Errorf("disk %s reports zero size", disk)
		}
		gb := (bytes + bytesPerGiB/2) / bytesPerGiB
		if gb <= 0 {
			gb = 1
		}
		return int32(gb), nil
	}
	if lastErr == nil {
		lastErr = os.ErrNotExist
	}
	return 0, fmt.Errorf("read size of disk %s: %w", disk, lastErr)
}

// ReadDiskLayout returns the root disk size and the data disks backing /var and
// /var/lib, using the provider's bus/unit conventions.
func ReadDiskLayout(h Host, p Platform) (osDiskGB int32, disks []DiskSpec, warnings []string, err error) {
	mounts, err := readMountInfo(h)
	if err != nil {
		return 0, nil, nil, err
	}
	resolver, err := newBlockResolver(h)
	if err != nil {
		return 0, nil, nil, err
	}
	resolveMount := func(mountPoint string) (string, int32, bool, error) {
		entry, ok := mounts[mountPoint]
		if !ok {
			return "", 0, false, nil
		}
		devName, err := resolver.nameForMajorMinor(entry.MajorMinor)
		if err != nil {
			return "", 0, false, fmt.Errorf("%s mount %s: %w", mountPoint, entry.MajorMinor, err)
		}
		disk, err := resolver.underlyingDisk(devName)
		if err != nil {
			return "", 0, false, fmt.Errorf("%s mount %s: %w", mountPoint, devName, err)
		}
		size, err := resolver.diskSizeGB(disk)
		if err != nil {
			return "", 0, false, fmt.Errorf("%s mount on %s: %w", mountPoint, disk, err)
		}
		return disk, size, true, nil
	}

	rootDisk, rootSize, ok, err := resolveMount("/")
	if err != nil {
		return 0, nil, nil, err
	}
	if !ok {
		return 0, nil, nil, fmt.Errorf("root mount '/' not found in host mountinfo")
	}
	osDiskGB = rootSize

	seenDataDisk := map[string]bool{}
	for _, mp := range []string{"/var", "/var/lib"} {
		disk, size, found, err := resolveMount(mp)
		if err != nil {
			return 0, nil, nil, err
		}
		if !found {
			warnings = append(warnings, fmt.Sprintf("no separate %s mount found on the node; no data disk emitted for it", mp))
			continue
		}
		if disk == rootDisk {
			warnings = append(warnings, fmt.Sprintf("%s is on the root disk %s; not emitted as a data disk", mp, disk))
			continue
		}
		if seenDataDisk[disk] {
			warnings = append(warnings, fmt.Sprintf("%s shares data disk %s with another mount; skipped duplicate disk", mp, disk))
			continue
		}
		seenDataDisk[disk] = true
		disks = append(disks, DiskSpec{
			SizeGB:     size,
			Mount:      mp,
			BusType:    "paravirtual",
			BusNumber:  p.DiskBus,
			UnitNumber: p.DiskUnit[mp],
		})
	}
	return osDiskGB, disks, warnings, nil
}
