package crgen

import (
	"fmt"
	"net"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

var hostnameWorkerRe = regexp.MustCompile(`(?i)^(.+)-wrk-(\d+)$`)

type hostIdentity struct {
	Hostname   string
	NamePrefix string
	Ordinal    int
}

func readIdentity(h Host) (hostIdentity, error) {
	raw, err := h.ReadData("etc/hostname")
	if err != nil {
		return hostIdentity{}, fmt.Errorf("read /etc/hostname: %w", err)
	}
	hostname := strings.TrimSpace(string(raw))
	hostname = strings.TrimSuffix(hostname, ".")
	if hostname == "" {
		return hostIdentity{}, fmt.Errorf("/etc/hostname is empty")
	}
	m := hostnameWorkerRe.FindStringSubmatch(hostname)
	if m == nil {
		return hostIdentity{}, fmt.Errorf("/etc/hostname %q does not match <namePrefix>-wrk-<ordinal>", hostname)
	}
	ordinal, err := strconv.Atoi(m[2])
	if err != nil || ordinal <= 0 {
		return hostIdentity{}, fmt.Errorf("/etc/hostname %q has invalid worker ordinal %q", hostname, m[2])
	}
	return hostIdentity{Hostname: hostname, NamePrefix: m[1], Ordinal: ordinal}, nil
}

type netplanCandidate struct {
	File     string
	NIC      string
	Address  string
	IP       net.IP
	Network  *net.IPNet
	DNS      []string
	Gateways []string
}

// hostInterfaceNames lists the host's non-loopback network interfaces from
// /sys/class/net (with /proc/net/dev as fallback). The netplan map key is only
// an arbitrary ID; old vSphere images use "nics" with match.name: ens*, while
// the real guest interface is ens192.
func hostInterfaceNames(h Host) []string {
	seen := map[string]bool{}
	if entries, err := os.ReadDir(h.RuntimeDir("sys/class/net")); err == nil {
		for _, e := range entries {
			name := e.Name()
			if name != "" && name != "lo" && !strings.HasPrefix(name, ".") {
				seen[name] = true
			}
		}
	}
	if len(seen) == 0 {
		if raw, err := h.ReadRuntime("proc/net/dev"); err == nil {
			for _, line := range strings.Split(string(raw), "\n") {
				if i := strings.IndexByte(line, ':'); i > 0 {
					name := strings.TrimSpace(line[:i])
					if name != "" && name != "lo" {
						seen[name] = true
					}
				}
			}
		}
	}
	out := make([]string, 0, len(seen))
	for name := range seen {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

// resolveNetplanNIC returns the kernel interface name for a netplan ethernet
// entry. If the key is already a real interface, it is used as-is; otherwise
// match.name (glob) or match.macaddress is resolved against the host.
func resolveNetplanNIC(h Host, key string, cfg map[string]any) string {
	interfaces := hostInterfaceNames(h)
	for _, iface := range interfaces {
		if iface == key {
			return key
		}
	}
	match, ok := asMap(cfg["match"])
	if ok {
		if patterns := asStrings(match["name"]); len(patterns) > 0 {
			var matches []string
			for _, iface := range interfaces {
				for _, pattern := range patterns {
					pattern = strings.TrimSpace(pattern)
					if pattern == "" {
						continue
					}
					if ok, err := path.Match(pattern, iface); err == nil && ok {
						matches = append(matches, iface)
						break
					}
				}
			}
			if len(matches) == 1 {
				return matches[0]
			}
			if len(matches) > 1 {
				var up []string
				for _, iface := range matches {
					raw, err := h.ReadRuntime("sys/class/net/" + iface + "/operstate")
					if err == nil && strings.TrimSpace(string(raw)) == "up" {
						up = append(up, iface)
					}
				}
				if len(up) == 1 {
					return up[0]
				}
				return matches[0]
			}
		}
		if macs := asStrings(match["macaddress"]); len(macs) > 0 {
			for _, iface := range interfaces {
				raw, err := h.ReadRuntime("sys/class/net/" + iface + "/address")
				if err != nil {
					continue
				}
				addr := strings.TrimSpace(string(raw))
				for _, want := range macs {
					if strings.EqualFold(addr, strings.TrimSpace(want)) {
						return iface
					}
				}
			}
		}
	}
	if len(interfaces) == 1 {
		return interfaces[0]
	}
	return key
}

func parseNetplanCandidates(h Host) ([]netplanCandidate, error) {
	dir := h.DataDir("etc/netplan")
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("no /etc/netplan directory found")
		}
		return nil, fmt.Errorf("read /etc/netplan: %w", err)
	}
	var files []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if strings.HasSuffix(name, ".yaml") || strings.HasSuffix(name, ".yml") {
			files = append(files, name)
		}
	}
	sort.Strings(files)
	var out []netplanCandidate
	for _, name := range files {
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return nil, fmt.Errorf("read /etc/netplan/%s: %w", name, err)
		}
		var doc any
		if err := yaml.Unmarshal(raw, &doc); err != nil {
			return nil, fmt.Errorf("parse /etc/netplan/%s: %w", name, err)
		}
		root, ok := doc.(map[string]any)
		if !ok {
			continue
		}
		network, ok := asMap(root["network"])
		if !ok {
			continue
		}
		ethernets, ok := asMap(network["ethernets"])
		if !ok {
			continue
		}
		nicNames := make([]string, 0, len(ethernets))
		for nic := range ethernets {
			nicNames = append(nicNames, nic)
		}
		sort.Strings(nicNames)
		for _, nic := range nicNames {
			cfg, ok := asMap(ethernets[nic])
			if !ok {
				continue
			}
			resolvedNIC := resolveNetplanNIC(h, nic, cfg)
			addrs := asStrings(cfg["addresses"])
			var dns []string
			if ns, ok := asMap(cfg["nameservers"]); ok {
				dns = asStrings(ns["addresses"])
			}
			gateways := parseNetplanGateways(cfg)
			for _, addr := range addrs {
				ip, ipnet, err := net.ParseCIDR(addr)
				if err != nil || ip.To4() == nil {
					continue
				}
				out = append(out, netplanCandidate{
					File:     name,
					NIC:      resolvedNIC,
					Address:  addr,
					IP:       ip.To4(),
					Network:  ipnet,
					DNS:      dns,
					Gateways: gateways,
				})
			}
		}
	}
	return out, nil
}

// parseNetplanGateways extracts IPv4 default-gateway candidates from one
// Ethernet interface definition: the modern routes list (to: default or
// 0.0.0.0/0, via: <ipv4>) and the legacy gateway4 key.
func parseNetplanGateways(cfg map[string]any) []string {
	seen := make(map[string]bool)
	var out []string
	add := func(raw string) {
		raw = strings.TrimSpace(raw)
		ip := net.ParseIP(raw)
		if ip == nil || ip.To4() == nil {
			return
		}
		gw := ip.To4().String()
		if !seen[gw] {
			seen[gw] = true
			out = append(out, gw)
		}
	}
	if raw, ok := cfg["gateway4"]; ok {
		if gw, ok := raw.(string); ok {
			add(gw)
		}
	}
	if rawRoutes, ok := cfg["routes"]; ok {
		routes := asSlice(rawRoutes)
		for _, item := range routes {
			route, ok := asMap(item)
			if !ok {
				continue
			}
			to, _ := route["to"].(string)
			to = strings.TrimSpace(to)
			if !strings.EqualFold(to, "default") && to != "0.0.0.0/0" {
				continue
			}
			via, _ := route["via"].(string)
			add(via)
		}
	}
	return out
}

func asSlice(v any) []any {
	switch t := v.(type) {
	case []any:
		return t
	case []string:
		out := make([]any, 0, len(t))
		for _, s := range t {
			out = append(out, s)
		}
		return out
	case nil:
		return nil
	default:
		return []any{t}
	}
}

func uniqueStrings(in []string) []string {
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

func usableGatewayIP(network *net.IPNet, raw string) (string, error) {
	ip := net.ParseIP(strings.TrimSpace(raw))
	if ip == nil || ip.To4() == nil {
		return "", fmt.Errorf("not an IPv4 address")
	}
	if network == nil {
		return "", fmt.Errorf("no CIDR available")
	}
	off, err := offsetInCIDR(network, ip)
	if err != nil {
		return "", err
	}
	ones, bits := network.Mask.Size()
	if bits == 32 && ones >= 0 {
		total := 1 << uint(32-ones)
		if off == 0 || off == total-1 {
			return "", fmt.Errorf("network or broadcast address of %s", network.String())
		}
	}
	return ip.To4().String(), nil
}

func asMap(v any) (map[string]any, bool) {
	switch t := v.(type) {
	case map[string]any:
		return t, true
	case map[any]any:
		m := make(map[string]any, len(t))
		for k, val := range t {
			m[fmt.Sprint(k)] = val
		}
		return m, true
	default:
		return nil, false
	}
}

func asStrings(v any) []string {
	switch t := v.(type) {
	case nil:
		return nil
	case []any:
		out := make([]string, 0, len(t))
		for _, item := range t {
			if s, ok := item.(string); ok {
				out = append(out, s)
			} else {
				out = append(out, fmt.Sprint(item))
			}
		}
		return out
	case []string:
		return t
	case string:
		return []string{t}
	default:
		return []string{fmt.Sprint(t)}
	}
}

var (
	masterHostRe = regexp.MustCompile(`(?i)-mst-\d+$`)
	workerHostRe = regexp.MustCompile(`(?i)-wrk-(\d+)$`)
)

func parseHosts(h Host) (byName map[string]string, masterCount int, maxWorkerOrdinal int, err error) {
	raw, err := h.ReadData("etc/hosts")
	if err != nil {
		return nil, 0, 0, fmt.Errorf("read /etc/hosts: %w", err)
	}
	byName = make(map[string]string)
	masters := make(map[string]bool)
	for _, line := range strings.Split(string(raw), "\n") {
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		ip := net.ParseIP(fields[0])
		if ip == nil {
			continue
		}
		for _, name := range fields[1:] {
			lower := strings.ToLower(strings.TrimSuffix(name, "."))
			byName[lower] = ip.String()
			if masterHostRe.MatchString(lower) {
				masters[lower] = true
			}
			if m := workerHostRe.FindStringSubmatch(lower); m != nil {
				if n, convErr := strconv.Atoi(m[1]); convErr == nil && n > maxWorkerOrdinal {
					maxWorkerOrdinal = n
				}
			}
		}
	}
	return byName, len(masters), maxWorkerOrdinal, nil
}

type networkInfo struct {
	NICName          string
	NodeIP           net.IP
	CIDR             *net.IPNet
	Gateway          string
	DNS              []string
	MasterCount      int32
	MaxWorkerOrdinal int
}

func discoverNetwork(h Host, id hostIdentity) (networkInfo, []string, error) {
	var warnings []string
	hostsByName, masterCount, maxWorkerOrdinal, err := parseHosts(h)
	if err != nil {
		return networkInfo{}, nil, err
	}
	if masterCount == 0 {
		return networkInfo{}, nil, fmt.Errorf("no control-plane hosts matching -mst-<n> found in /etc/hosts")
	}
	if maxWorkerOrdinal > id.Ordinal {
		warnings = append(warnings, fmt.Sprintf("/etc/hosts lists a higher worker ordinal (-wrk-%02d) than this node %s: default replicas and computed vmIPOffset are anchored on this node; rerun on the highest-numbered worker or pass --replicas %d and verify --vm-ip-offset with the highest worker's IP",
			maxWorkerOrdinal, id.Hostname, maxWorkerOrdinal))
	}
	candidates, err := parseNetplanCandidates(h)
	if err != nil {
		return networkInfo{}, nil, err
	}
	if len(candidates) == 0 {
		return networkInfo{}, nil, fmt.Errorf("no static IPv4 address found in /etc/netplan")
	}
	var chosen *netplanCandidate
	if hostIP, ok := hostsByName[strings.ToLower(id.Hostname)]; ok {
		if ip := net.ParseIP(hostIP); ip != nil {
			for i := range candidates {
				if candidates[i].IP.Equal(ip.To4()) {
					chosen = &candidates[i]
					break
				}
			}
			if chosen == nil {
				warnings = append(warnings, fmt.Sprintf("node IP %s from /etc/hosts was not found in /etc/netplan; using first static IPv4 address %s", hostIP, candidates[0].Address))
			}
		}
	}
	if chosen == nil {
		chosen = &candidates[0]
	}

	// Netplan may split interface config across files; if the chosen file has
	// no route, look for the gateway in other candidates with the same NIC/IP.
	gateways := uniqueStrings(chosen.Gateways)
	if len(gateways) == 0 {
		var fromSiblings []string
		for i := range candidates {
			c := &candidates[i]
			if c.NIC == chosen.NIC && c.IP.Equal(chosen.IP) {
				fromSiblings = append(fromSiblings, c.Gateways...)
			}
		}
		gateways = uniqueStrings(fromSiblings)
	}
	gateway := ""
	switch len(gateways) {
	case 0:
		warnings = append(warnings, fmt.Sprintf(
			"no IPv4 default gateway found in /etc/netplan for %s (%s); add spec.ipPlan.gateway manually",
			chosen.NIC, chosen.Address))
	case 1:
		gw, err := usableGatewayIP(chosen.Network, gateways[0])
		if err != nil {
			warnings = append(warnings, fmt.Sprintf(
				"default gateway %s on %s is not usable in %s (%v); spec.ipPlan.gateway not emitted",
				gateways[0], chosen.NIC, chosen.Network.String(), err))
		} else {
			gateway = gw
		}
	default:
		warnings = append(warnings, fmt.Sprintf(
			"multiple IPv4 default gateways found in /etc/netplan for %s (%s): %s; spec.ipPlan.gateway not emitted - add it manually",
			chosen.NIC, chosen.Address, strings.Join(gateways, ", ")))
	}

	dns := parseResolvedDNS(h)
	if len(dns) == 0 {
		dns = chosen.DNS
	}

	return networkInfo{
		NICName:          chosen.NIC,
		NodeIP:           chosen.IP,
		CIDR:             chosen.Network,
		Gateway:          gateway,
		DNS:              dns,
		MasterCount:      int32(masterCount),
		MaxWorkerOrdinal: maxWorkerOrdinal,
	}, warnings, nil
}

func parseResolvedDNS(h Host) []string {
	for _, rel := range []string{
		"etc/systemd/resolved.conf.d/nodescale.conf",
		"etc/systemd/resolved.conf",
	} {
		raw, ok, err := h.ReadDataOptional(rel)
		if err != nil || !ok {
			continue
		}
		var out []string
		for _, line := range strings.Split(string(raw), "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
				continue
			}
			if strings.HasPrefix(line, "DNS=") {
				for _, value := range strings.Fields(strings.TrimPrefix(line, "DNS=")) {
					if value != "" {
						out = append(out, value)
					}
				}
			}
		}
		if len(out) > 0 {
			return out
		}
	}
	return nil
}

func parseJoinEndpoint(h Host) (string, error) {
	raw, err := h.ReadData("etc/kubernetes/kubelet.conf")
	if err != nil {
		return "", fmt.Errorf("read /etc/kubernetes/kubelet.conf: %w", err)
	}
	var cfg struct {
		Clusters []struct {
			Cluster struct {
				Server string `yaml:"server"`
			} `yaml:"cluster"`
		} `yaml:"clusters"`
	}
	if err := yaml.Unmarshal(raw, &cfg); err != nil {
		return "", fmt.Errorf("parse /etc/kubernetes/kubelet.conf: %w", err)
	}
	for _, c := range cfg.Clusters {
		server := strings.TrimSpace(c.Cluster.Server)
		if server == "" {
			continue
		}
		if u, err := url.Parse(server); err == nil && u.Host != "" {
			return u.Host, nil
		}
		server = strings.TrimPrefix(server, "https://")
		server = strings.TrimPrefix(server, "http://")
		if i := strings.IndexByte(server, '/'); i >= 0 {
			server = server[:i]
		}
		if server != "" {
			return server, nil
		}
	}
	return "", fmt.Errorf("no cluster server URL found in /etc/kubernetes/kubelet.conf")
}

func parseChronyNTP(h Host) []string {
	var files []string
	files = append(files, "etc/chrony/chrony.conf")
	if entries, err := os.ReadDir(h.DataDir("etc/chrony/sources.d")); err == nil {
		var names []string
		for _, e := range entries {
			if !e.IsDir() && (strings.HasSuffix(e.Name(), ".sources") || strings.HasSuffix(e.Name(), ".conf")) {
				names = append(names, e.Name())
			}
		}
		sort.Strings(names)
		for _, n := range names {
			files = append(files, "etc/chrony/sources.d/"+n)
		}
	}
	var out []string
	seen := make(map[string]bool)
	for _, rel := range files {
		raw, ok, err := h.ReadDataOptional(rel)
		if err != nil || !ok {
			continue
		}
		for _, line := range strings.Split(string(raw), "\n") {
			trim := strings.TrimSpace(line)
			if trim == "" || strings.HasPrefix(trim, "#") || strings.HasPrefix(trim, ";") {
				continue
			}
			fields := strings.Fields(trim)
			if len(fields) >= 2 && (strings.EqualFold(fields[0], "server") || strings.EqualFold(fields[0], "pool")) {
				host := strings.Trim(fields[1], "\"'")
				if host != "" && !seen[host] {
					seen[host] = true
					out = append(out, host)
				}
			}
		}
	}
	return out
}
