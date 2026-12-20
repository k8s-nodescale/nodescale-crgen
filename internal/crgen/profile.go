package crgen

import (
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

type passwdEntry struct {
	Name  string
	UID   int32
	GID   int32
	Gecos string
	Home  string
	Shell string
}

func readUserData(h Host) string {
	raw, ok, err := h.ReadDataOptional("var/lib/cloud/instance/user-data.txt")
	if err != nil || !ok {
		return ""
	}
	return string(raw)
}

var (
	userDataUserNameRe     = regexp.MustCompile(`(?m)^\s*-\s+name:\s+["']?([A-Za-z0-9._-]+)["']?\s*$`)
	userDataForSrcRe       = regexp.MustCompile(`(?m)for\s+src\s+in\s+([^\n;]+)`)
	userDataK8sKeyURLRe    = regexp.MustCompile(`(?m)^\s*k8s_key_url=["']([^"']*)["']`)
	userDataMirrorRe       = regexp.MustCompile(`(?m)^\s*mirror=["']([^"']*)["']`)
	systemdDeb822URIsRe    = regexp.MustCompile(`(?mi)^\s*URIs:\s*(.+?)\s*$`)
	systemdDebLineRe       = regexp.MustCompile(`(?mi)^\s*deb\s+(?:\[[^\]]*\]\s+)?(\S+)`)
	containerdSectionRe    = regexp.MustCompile(`(?m)^\s*\[([^\]]+)\]\s*$`)
	containerdMirrorRe     = regexp.MustCompile(`registry\.mirrors\.(?:"([^"]+)"|'([^']+)')`)
	containerdEndpointRe   = regexp.MustCompile(`(?s)endpoint\s*=\s*\[(.*?)\]`)
	containerdQuotedRe     = regexp.MustCompile(`"([^"]*)"|'([^']*)'`)
	containerdSandboxImgRe = regexp.MustCompile(`(?m)^\s*sandbox_image\s*=\s*["']([^"']*)["']`)
	containerdSandboxRe    = regexp.MustCompile(`(?m)^\s*sandbox\s*=\s*["']([^"']*)["']`)
	containerdInsecureRe   = regexp.MustCompile(`(?mi)^\s*insecure_skip_verify\s*=\s*true\s*$`)
	certsHostServerRe      = regexp.MustCompile(`(?m)^\s*server\s*=\s*["']([^"']*)["']`)
	certsHostSkipVerifyRe  = regexp.MustCompile(`(?mi)^\s*skip_verify\s*=\s*true\s*$`)
)

func readPasswd(h Host) ([]passwdEntry, error) {
	raw, err := h.ReadData("etc/passwd")
	if err != nil {
		return nil, fmt.Errorf("read /etc/passwd: %w", err)
	}
	var out []passwdEntry
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.TrimSpace(line) == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Split(line, ":")
		if len(f) < 7 {
			continue
		}
		uid, err1 := strconv.ParseInt(f[2], 10, 32)
		gid, err2 := strconv.ParseInt(f[3], 10, 32)
		if err1 != nil || err2 != nil {
			continue
		}
		out = append(out, passwdEntry{
			Name:  f[0],
			UID:   int32(uid),
			GID:   int32(gid),
			Gecos: f[4],
			Home:  f[5],
			Shell: f[6],
		})
	}
	return out, nil
}

func chooseAdminUser(entries []passwdEntry, userData string, h Host) (passwdEntry, []string, error) {
	var warnings []string
	byName := make(map[string]passwdEntry, len(entries))
	for _, e := range entries {
		byName[e.Name] = e
	}
	if userData != "" {
		if m := userDataUserNameRe.FindStringSubmatch(userData); m != nil {
			if e, ok := byName[m[1]]; ok {
				return e, nil, nil
			}
		}
	}
	var regular []passwdEntry
	for _, e := range entries {
		if e.UID < 1000 || e.UID >= 65534 {
			continue
		}
		if strings.HasSuffix(e.Shell, "nologin") || strings.HasSuffix(e.Shell, "/false") {
			continue
		}
		regular = append(regular, e)
	}
	if len(regular) == 0 {
		return passwdEntry{}, nil, fmt.Errorf("no regular admin user (uid >= 1000) found in /etc/passwd")
	}
	sort.Slice(regular, func(i, j int) bool { return regular[i].UID < regular[j].UID })
	if len(regular) > 1 {
		for _, e := range regular {
			if authorizedKeyLines(h, e.Home) > 0 {
				warnings = append(warnings, fmt.Sprintf("multiple candidates for osUser; using %s because its authorized_keys is non-empty", e.Name))
				return e, warnings, nil
			}
		}
		for _, e := range regular {
			if hash, err := readShadowHash(h, e.Name); err == nil && hash != "" && !strings.HasPrefix(hash, "!") && !strings.HasPrefix(hash, "*") {
				warnings = append(warnings, fmt.Sprintf("multiple candidates for osUser; using %s because it has a usable password hash in /etc/shadow", e.Name))
				return e, warnings, nil
			}
		}
		warnings = append(warnings, fmt.Sprintf("multiple candidates for osUser; using first regular user %s", regular[0].Name))
	}
	return regular[0], warnings, nil
}

func authorizedKeyLines(h Host, home string) int {
	rel := strings.TrimPrefix(home, "/") + "/.ssh/authorized_keys"
	raw, ok, err := h.ReadDataOptional(rel)
	if err != nil || !ok {
		return 0
	}
	count := 0
	for _, line := range strings.Split(string(raw), "\n") {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		count++
	}
	return count
}

func readShadowHash(h Host, user string) (string, error) {
	raw, err := h.ReadData("etc/shadow")
	if err != nil {
		return "", fmt.Errorf("read /etc/shadow: %w", err)
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if line == "" {
			continue
		}
		f := strings.SplitN(line, ":", 3)
		if len(f) >= 2 && f[0] == user {
			return f[1], nil
		}
	}
	return "", fmt.Errorf("user %q not found in /etc/shadow", user)
}

type cloudConfigUserData struct {
	Users []struct {
		Name              string   `yaml:"name"`
		SSHAuthorizedKeys []string `yaml:"ssh_authorized_keys"`
	} `yaml:"users"`
}

// userDataAuthorizedKey returns the key exactly as the cloud-init user-data
// declares it. The Ansible/controller profile is built from that variable, and
// authorized_keys can normalize spacing (cloud-init may collapse repeated
// spaces), which would change the profile hash.
func userDataAuthorizedKey(userData, userName string) (string, int) {
	if userData == "" {
		return "", 0
	}
	var cfg cloudConfigUserData
	if err := yaml.Unmarshal([]byte(userData), &cfg); err != nil {
		return "", 0
	}
	for _, u := range cfg.Users {
		if u.Name != userName {
			continue
		}
		count := 0
		first := ""
		for _, key := range u.SSHAuthorizedKeys {
			t := strings.TrimSpace(key)
			if t == "" || strings.HasPrefix(t, "#") {
				continue
			}
			count++
			if first == "" {
				first = t
			}
		}
		return first, count
	}
	return "", 0
}

func readAuthorizedKey(h Host, home, userData, userName string) (string, []string, error) {
	if key, count := userDataAuthorizedKey(userData, userName); key != "" {
		var warnings []string
		if count > 1 {
			warnings = append(warnings, fmt.Sprintf("%d ssh_authorized_keys in cloud-init user-data for %s; sshAuthorizedKey uses only the first", count, userName))
		}
		return key, warnings, nil
	}
	rel := strings.TrimPrefix(home, "/") + "/.ssh/authorized_keys"
	raw, ok, err := h.ReadDataOptional(rel)
	if err != nil {
		return "", nil, fmt.Errorf("read /%s: %w", rel, err)
	}
	if !ok {
		return "", []string{fmt.Sprintf("authorized_keys not found for %s; sshAuthorizedKey will be empty", home)}, nil
	}
	var keys []string
	for _, line := range strings.Split(string(raw), "\n") {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		keys = append(keys, t)
	}
	if len(keys) == 0 {
		return "", []string{fmt.Sprintf("no usable key in /%s; sshAuthorizedKey will be empty", rel)}, nil
	}
	var warnings []string
	if len(keys) > 1 {
		warnings = append(warnings, fmt.Sprintf("%d keys in /%s; sshAuthorizedKey uses only the first", len(keys), rel))
	}
	return keys[0], warnings, nil
}

func allowedSourcesFromUserData(userData string) []string {
	if userData == "" {
		return nil
	}
	m := userDataForSrcRe.FindStringSubmatch(userData)
	if m == nil {
		return nil
	}
	rest := m[1]
	if i := strings.Index(rest, " do"); i >= 0 {
		rest = rest[:i]
	}
	var out []string
	seen := make(map[string]bool)
	for _, raw := range strings.Fields(rest) {
		tok := strings.Trim(raw, `"'`)
		if tok == "" || tok == ";" || tok == "do" {
			continue
		}
		if !seen[tok] {
			seen[tok] = true
			out = append(out, tok)
		}
	}
	return out
}

func allowedSourcesFromSshd(h Host, warnings *[]string) []string {
	var files []string
	if raw, ok, err := h.ReadDataOptional("etc/ssh/sshd_config"); err == nil && ok {
		_ = raw
		files = append(files, "etc/ssh/sshd_config")
	}
	if dir := h.DataDir("etc/ssh/sshd_config.d"); dir != "" {
		if entries, err := os.ReadDir(dir); err == nil {
			var names []string
			for _, e := range entries {
				if !e.IsDir() && strings.HasSuffix(e.Name(), ".conf") {
					names = append(names, e.Name())
				}
			}
			sort.Strings(names)
			for _, n := range names {
				files = append(files, "etc/ssh/sshd_config.d/"+n)
			}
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
			t := strings.TrimSpace(line)
			if strings.HasPrefix(t, "#") {
				continue
			}
			fields := strings.Fields(t)
			if len(fields) < 2 || fields[0] != "AllowUsers" {
				continue
			}
			for _, tok := range fields[1:] {
				if !seen[tok] {
					seen[tok] = true
					out = append(out, tok)
				}
			}
		}
	}
	if len(out) > 0 {
		*warnings = append(*warnings, "cloud-init user-data has no SSH source list; sshAllowedSources was taken from sshd_config AllowUsers and may include image baseline entries - review before apply")
	}
	return out
}

func findNonEmptySubmatch(re *regexp.Regexp, text string) string {
	for _, m := range re.FindAllStringSubmatch(text, -1) {
		if len(m) > 1 && strings.TrimSpace(m[1]) != "" {
			return strings.TrimSpace(m[1])
		}
	}
	return ""
}

func discoverAptMirror(h Host, userData string, warnings *[]string) string {
	if raw, ok, err := h.ReadDataOptional("etc/apt/sources.list.d/nodescale.sources"); err == nil && ok {
		if m := systemdDeb822URIsRe.FindStringSubmatch(string(raw)); m != nil {
			if fields := strings.Fields(m[1]); len(fields) > 0 {
				return fields[0]
			}
		}
	}
	if mirror := findNonEmptySubmatch(userDataMirrorRe, userData); mirror != "" {
		return mirror
	}
	// Last resort: first active deb line outside the Kubernetes list.
	if raw, ok, err := h.ReadDataOptional("etc/apt/sources.list"); err == nil && ok {
		if m := systemdDebLineRe.FindStringSubmatch(string(raw)); m != nil {
			return m[1]
		}
	}
	if entries, err := os.ReadDir(h.DataDir("etc/apt/sources.list.d")); err == nil {
		var names []string
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			if strings.Contains(strings.ToLower(e.Name()), "kubernetes") {
				continue
			}
			names = append(names, e.Name())
		}
		sort.Strings(names)
		for _, n := range names {
			raw, ok, err := h.ReadDataOptional("etc/apt/sources.list.d/" + n)
			if err != nil || !ok {
				continue
			}
			if strings.HasSuffix(n, ".sources") {
				if m := systemdDeb822URIsRe.FindStringSubmatch(string(raw)); m != nil {
					if fields := strings.Fields(m[1]); len(fields) > 0 {
						return fields[0]
					}
				}
			} else if strings.HasSuffix(n, ".list") {
				if m := systemdDebLineRe.FindStringSubmatch(string(raw)); m != nil {
					return m[1]
				}
			}
		}
	}
	*warnings = append(*warnings, "apt mirror not found in guest files; profile apt.mirror is empty")
	return ""
}

func isPublicK8sAptSource(rawURL string) bool {
	u, err := url.Parse(rawURL)
	if err == nil && u.Host == "pkgs.k8s.io" {
		return true
	}
	return strings.Contains(rawURL, "pkgs.k8s.io/")
}

// discoverK8sAptKeyURL returns the Kubernetes apt key URL. The cloud-init
// user-data is preferred (some Terraform images carry k8s_key_url there); on
// the standard Terraform/Ansible vSphere workers the key URL is only in the
// Ansible dictionary, but the guest's kubernetes.list carries the Nexus
// repository URL, from which the matching hosted-repokeys key URL follows the
// site's naming convention:
//
//	<scheme>://<host>/repository/k8s.core.stable.v1.28
//	-> <scheme>://<host>/repository/hosted-repokeys/apt-kubernetes-28/kubernetes-apt-keyring.gpg
func discoverK8sAptKeyURL(userData, aptSource, k8sVersion string) string {
	if keyURL := findNonEmptySubmatch(userDataK8sKeyURLRe, userData); keyURL != "" {
		return keyURL
	}
	if aptSource == "" || isPublicK8sAptSource(aptSource) {
		return ""
	}
	u, err := url.Parse(aptSource)
	if err != nil || u.Host == "" {
		return ""
	}
	minor := ""
	for _, segment := range strings.Split(strings.Trim(u.Path, "/"), "/") {
		const marker = "k8s.core.stable.v"
		if i := strings.Index(segment, marker); i >= 0 {
			version := segment[i+len(marker):]
			if j := strings.LastIndexByte(version, '.'); j >= 0 {
				minor = version[j+1:]
			} else {
				minor = version
			}
			break
		}
	}
	if minor == "" {
		parts := strings.Split(strings.TrimSpace(k8sVersion), ".")
		if len(parts) >= 2 {
			minor = parts[1]
		}
	}
	if minor == "" {
		return ""
	}
	for _, r := range minor {
		if r < '0' || r > '9' {
			return ""
		}
	}
	return u.Scheme + "://" + u.Host + "/repository/hosted-repokeys/apt-kubernetes-" + minor + "/kubernetes-apt-keyring.gpg"
}

func discoverK8sAptSource(h Host) string {
	var candidates []string
	if raw, ok, err := h.ReadDataOptional("etc/apt/sources.list.d/kubernetes.list"); err == nil && ok {
		for _, line := range strings.Split(string(raw), "\n") {
			t := strings.TrimSpace(line)
			if t == "" || strings.HasPrefix(t, "#") {
				continue
			}
			if m := systemdDebLineRe.FindStringSubmatch(t); m != nil {
				candidates = append(candidates, m[1])
			}
		}
	}
	if len(candidates) == 0 {
		if entries, err := os.ReadDir(h.DataDir("etc/apt/sources.list.d")); err == nil {
			var names []string
			for _, e := range entries {
				if !e.IsDir() && strings.Contains(strings.ToLower(e.Name()), "kubernetes") && strings.HasSuffix(e.Name(), ".sources") {
					names = append(names, e.Name())
				}
			}
			sort.Strings(names)
			for _, n := range names {
				raw, ok, err := h.ReadDataOptional("etc/apt/sources.list.d/" + n)
				if err != nil || !ok {
					continue
				}
				if m := systemdDeb822URIsRe.FindStringSubmatch(string(raw)); m != nil {
					if fields := strings.Fields(m[1]); len(fields) > 0 {
						candidates = append(candidates, fields[0])
					}
				}
			}
		}
	}
	for _, c := range candidates {
		if isPublicK8sAptSource(c) {
			return ""
		}
		return strings.TrimRight(c, "/")
	}
	return ""
}

func readDpkgVersions(h Host) (map[string]string, error) {
	raw, err := h.ReadData("var/lib/dpkg/status")
	if err != nil {
		return nil, fmt.Errorf("read /var/lib/dpkg/status: %w", err)
	}
	versions := make(map[string]string)
	pkg, ver := "", ""
	flush := func() {
		if pkg != "" && ver != "" {
			versions[pkg] = ver
		}
		pkg, ver = "", ""
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.TrimSpace(line) == "" {
			flush()
			continue
		}
		if strings.HasPrefix(line, "Package: ") {
			if pkg != "" && ver != "" {
				versions[pkg] = ver
			}
			pkg = strings.TrimSpace(strings.TrimPrefix(line, "Package: "))
			ver = ""
			continue
		}
		if strings.HasPrefix(line, "Version: ") && pkg != "" && ver == "" {
			ver = strings.TrimSpace(strings.TrimPrefix(line, "Version: "))
		}
	}
	flush()
	return versions, nil
}

type containerdConfig struct {
	Sandbox  string
	Mirrors  map[string][]string
	Insecure bool
}

func parseContainerdTOML(content string, cfg *containerdConfig) {
	if cfg.Mirrors == nil {
		cfg.Mirrors = make(map[string][]string)
	}
	for _, re := range []*regexp.Regexp{containerdSandboxImgRe, containerdSandboxRe} {
		for _, m := range re.FindAllStringSubmatch(content, -1) {
			if len(m) > 1 && strings.TrimSpace(m[1]) != "" {
				cfg.Sandbox = strings.TrimSpace(m[1])
			}
		}
	}
	if containerdInsecureRe.MatchString(content) {
		cfg.Insecure = true
	}
	loc := containerdSectionRe.FindAllStringSubmatchIndex(content, -1)
	for i, pos := range loc {
		header := content[pos[2]:pos[3]]
		start := pos[1]
		end := len(content)
		if i+1 < len(loc) {
			end = loc[i+1][0]
		}
		block := content[start:end]
		m := containerdMirrorRe.FindStringSubmatch(header)
		if m == nil {
			continue
		}
		host := m[1]
		if host == "" {
			host = m[2]
		}
		em := containerdEndpointRe.FindStringSubmatch(block)
		if em == nil {
			continue
		}
		var endpoints []string
		for _, qm := range containerdQuotedRe.FindAllStringSubmatch(em[1], -1) {
			val := qm[1]
			if val == "" {
				val = qm[2]
			}
			if val != "" {
				endpoints = append(endpoints, val)
			}
		}
		if len(endpoints) > 0 {
			cfg.Mirrors[host] = endpoints
			for _, ep := range endpoints {
				if strings.HasPrefix(strings.ToLower(ep), "http://") {
					cfg.Insecure = true
				}
			}
		}
	}
}

func discoverContainerd(h Host, version string, warnings *[]string) (*ContainerdSpec, error) {
	cfg := &containerdConfig{Mirrors: make(map[string][]string)}
	if raw, ok, err := h.ReadDataOptional("etc/containerd/config.toml"); err == nil && ok {
		parseContainerdTOML(string(raw), cfg)
	}
	confDir := h.DataDir("etc/containerd/conf.d")
	if entries, err := os.ReadDir(confDir); err == nil {
		var names []string
		for _, e := range entries {
			if !e.IsDir() && (strings.HasSuffix(e.Name(), ".toml") || strings.HasSuffix(e.Name(), ".conf")) {
				names = append(names, e.Name())
			}
		}
		sort.Strings(names)
		for _, n := range names {
			raw, ok, err := h.ReadDataOptional("etc/containerd/conf.d/" + n)
			if err != nil || !ok {
				continue
			}
			parseContainerdTOML(string(raw), cfg)
		}
	}
	// containerd 2.x stores per-registry settings in certs.d/<host>/hosts.toml.
	certsDir := h.DataDir("etc/containerd/certs.d")
	if entries, err := os.ReadDir(certsDir); err == nil {
		var hosts []string
		for _, e := range entries {
			if e.IsDir() {
				hosts = append(hosts, e.Name())
			}
		}
		sort.Strings(hosts)
		for _, host := range hosts {
			raw, ok, err := h.ReadDataOptional("etc/containerd/certs.d/" + host + "/hosts.toml")
			if err != nil || !ok {
				continue
			}
			content := string(raw)
			var endpoints []string
			for _, m := range certsHostServerRe.FindAllStringSubmatch(content, -1) {
				if len(m) > 1 && m[1] != "" {
					endpoints = append(endpoints, m[1])
					if strings.HasPrefix(strings.ToLower(m[1]), "http://") {
						cfg.Insecure = true
					}
				}
			}
			if len(endpoints) > 0 {
				if cfg.Mirrors == nil {
					cfg.Mirrors = make(map[string][]string)
				}
				cfg.Mirrors[host] = endpoints
			}
			if certsHostSkipVerifyRe.MatchString(content) {
				cfg.Insecure = true
			}
		}
	}
	if cfg.Sandbox == "" {
		*warnings = append(*warnings, "containerd sandbox image not found in /etc/containerd configuration; profile containerd.sandboxImage is empty")
	}
	spec := &ContainerdSpec{
		Version:            version,
		SandboxImage:       cfg.Sandbox,
		InsecureSkipVerify: cfg.Insecure,
	}
	if len(cfg.Mirrors) > 0 {
		spec.Mirrors = cfg.Mirrors
	}
	return spec, nil
}

func discoverSysctls(h Host) map[string]string {
	out := make(map[string]string)
	raw, ok, err := h.ReadDataOptional("etc/sysctl.d/99-zzz-nodescale.conf")
	if err != nil || !ok {
		return out
	}
	for _, line := range strings.Split(string(raw), "\n") {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "#") || strings.HasPrefix(t, ";") {
			continue
		}
		k, v, found := strings.Cut(t, "=")
		if !found {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if k == "" {
			continue
		}
		if len(v) >= 2 && ((v[0] == '"' && v[len(v)-1] == '"') || (v[0] == '\'' && v[len(v)-1] == '\'')) {
			v = v[1 : len(v)-1]
		}
		out[k] = v
	}
	return out
}

func discoverKernelModules(h Host) []string {
	out := make([]string, 0)
	raw, ok, err := h.ReadDataOptional("etc/modules-load.d/nodescale.conf")
	if err != nil || !ok {
		return out
	}
	for _, line := range strings.Split(string(raw), "\n") {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		fields := strings.Fields(t)
		if len(fields) > 0 {
			out = append(out, fields[0])
		}
	}
	return out
}

func discoverProfile(h Host, netInfo networkInfo, provider string) (ProfileSpec, []string, error) {
	var warnings []string
	userData := readUserData(h)
	if userData == "" {
		warnings = append(warnings, "cloud-init user-data (/var/lib/cloud/instance/user-data.txt) not found; some profile fields use fallbacks")
	}

	entries, err := readPasswd(h)
	if err != nil {
		return ProfileSpec{}, nil, err
	}
	user, userWarnings, err := chooseAdminUser(entries, userData, h)
	if err != nil {
		return ProfileSpec{}, nil, err
	}
	warnings = append(warnings, userWarnings...)

	hash, err := readShadowHash(h, user.Name)
	if err != nil {
		return ProfileSpec{}, nil, err
	}
	if hash == "" || strings.HasPrefix(hash, "!") || strings.HasPrefix(hash, "*") {
		warnings = append(warnings, fmt.Sprintf("osPasswordHash for %s is locked/empty in /etc/shadow; review profile osPasswordHash before apply", user.Name))
	}

	authorizedKey, keyWarnings, err := readAuthorizedKey(h, user.Home, userData, user.Name)
	if err != nil {
		return ProfileSpec{}, nil, err
	}
	warnings = append(warnings, keyWarnings...)

	allowedSources := allowedSourcesFromUserData(userData)
	if len(allowedSources) == 0 {
		allowedSources = allowedSourcesFromSshd(h, &warnings)
	}
	if len(allowedSources) == 0 {
		warnings = append(warnings, "sshAllowedSources not found in user-data or sshd_config; profile list is empty")
	}

	versions, err := readDpkgVersions(h)
	if err != nil {
		return ProfileSpec{}, nil, err
	}
	k8sVersion := versions["kubeadm"]
	if k8sVersion == "" {
		k8sVersion = versions["kubelet"]
	}
	if k8sVersion == "" {
		k8sVersion = versions["kubectl"]
	}
	if k8sVersion == "" {
		return ProfileSpec{}, nil, fmt.Errorf("kubeadm/kubelet package version not found in /var/lib/dpkg/status")
	}
	k8sMinor := minorRepo(k8sVersion)
	if k8sMinor == "" {
		return ProfileSpec{}, nil, fmt.Errorf("cannot derive k8sMinorRepo from k8sVersion %q", k8sVersion)
	}
	containerdVersion := versions["containerd"]
	if containerdVersion == "" {
		containerdVersion = versions["containerd.io"]
	}
	if containerdVersion == "" {
		return ProfileSpec{}, nil, fmt.Errorf("containerd package version not found in /var/lib/dpkg/status")
	}
	containerdSpec, err := discoverContainerd(h, containerdVersion, &warnings)
	if err != nil {
		return ProfileSpec{}, nil, err
	}

	aptMirror := discoverAptMirror(h, userData, &warnings)
	var criToolsVersion, k8sAptSource, k8sAptKeyURL string
	switch provider {
	case "vcd":
		// The vCD profile template includes criToolsVersion and has no
		// k8sAptSource/k8sAptKeyUrl fields.
		criToolsVersion = versions["cri-tools"]
	case "vsphere":
		// The vSphere profile template has no criToolsVersion and always
		// declares k8sAptSource and k8sAptKeyUrl.
		k8sAptSource = discoverK8sAptSource(h)
		k8sAptKeyURL = discoverK8sAptKeyURL(userData, k8sAptSource, k8sVersion)
		if k8sAptSource != "" && k8sAptKeyURL == "" {
			warnings = append(warnings, "spec.k8sAptSource is a site mirror but k8s_key_url was not found in cloud-init user-data and could not be derived from the apt source; set profile k8sAptKeyUrl before apply")
		}
	}

	spec := ProfileSpec{
		OSUser:            user.Name,
		OSUserUID:         user.UID,
		OSUserGID:         user.GID,
		OSUserGecos:       user.Gecos,
		OSPasswordHash:    hash,
		SSHAuthorizedKey:  authorizedKey,
		SSHAllowedSources: allowedSources,
		NICName:           netInfo.NICName,
		DNS:               netInfo.DNS,
		NTPServers:        parseChronyNTP(h),
		Timezone:          discoverTimezone(h),
		SudoersGroups:     discoverSudoersGroups(h),
		AccessGroups:      discoverAccessGroups(h, user.Name),
		K8sVersion:        k8sVersion,
		K8sMinorRepo:      k8sMinor,
		CriToolsVersion:   criToolsVersion,
		K8sAptSource:      k8sAptSource,
		K8sAptKeyURL:      k8sAptKeyURL,
		Containerd:        containerdSpec,
		Apt:               &AptSpec{Mirror: aptMirror},
		Sysctls:           discoverSysctls(h),
		KernelModules:     discoverKernelModules(h),
	}
	if spec.Sysctls == nil {
		spec.Sysctls = map[string]string{}
	}
	if spec.KernelModules == nil {
		spec.KernelModules = []string{}
	}
	return spec, warnings, nil
}

func minorRepo(k8sVersion string) string {
	v := k8sVersion
	if i := strings.IndexByte(v, '-'); i >= 0 {
		v = v[:i]
	}
	parts := strings.Split(v, ".")
	if len(parts) < 2 {
		return ""
	}
	return "v" + parts[0] + "." + parts[1]
}

func discoverTimezone(h Host) string {
	if raw, ok, err := h.ReadDataOptional("etc/timezone"); err == nil && ok {
		if tz := strings.TrimSpace(string(raw)); tz != "" {
			return tz
		}
	}
	link, err := os.Readlink(h.DataPath("etc/localtime"))
	if err != nil {
		return ""
	}
	link = filepath.ToSlash(link)
	if i := strings.Index(link, "zoneinfo/"); i >= 0 {
		return strings.TrimPrefix(link[i+len("zoneinfo/"):], "/")
	}
	return ""
}

var sudoersGroupRe = regexp.MustCompile(`(?m)^\s*%([A-Za-z0-9_.@-]+)\s+ALL=.*NOPASSWD`)

func discoverSudoersGroups(h Host) []string {
	var files []string
	files = append(files, "etc/sudoers")
	if entries, err := os.ReadDir(h.DataDir("etc/sudoers.d")); err == nil {
		var names []string
		for _, e := range entries {
			if !e.IsDir() && !strings.HasPrefix(e.Name(), ".") && !strings.HasSuffix(e.Name(), "~") {
				names = append(names, e.Name())
			}
		}
		sort.Strings(names)
		for _, n := range names {
			files = append(files, "etc/sudoers.d/"+n)
		}
	}
	var out []string
	seen := make(map[string]bool)
	for _, rel := range files {
		raw, ok, err := h.ReadDataOptional(rel)
		if err != nil || !ok {
			continue
		}
		for _, m := range sudoersGroupRe.FindAllStringSubmatch(string(raw), -1) {
			if len(m) > 1 && !seen[m[1]] {
				seen[m[1]] = true
				out = append(out, m[1])
			}
		}
	}
	return out
}

func discoverAccessGroups(h Host, adminUser string) []string {
	raw, ok, err := h.ReadDataOptional("etc/security/access.conf")
	if err != nil || !ok {
		return nil
	}
	var out []string
	seen := make(map[string]bool)
	for _, line := range strings.Split(string(raw), "\n") {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		parts := strings.SplitN(t, ":", 3)
		if len(parts) != 3 {
			continue
		}
		if strings.TrimSpace(parts[0]) != "+" || strings.TrimSpace(parts[2]) != "ALL" {
			continue
		}
		name := strings.TrimSpace(parts[1])
		if name == "" || name == adminUser || seen[name] {
			continue
		}
		seen[name] = true
		out = append(out, name)
	}
	return out
}

var pemCertRe = regexp.MustCompile(`(?s)-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----`)

func discoverCorpCABundle(h Host) string {
	dir := h.DataDir("usr/local/share/ca-certificates")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return ""
	}
	var names []string
	for _, e := range entries {
		if !e.IsDir() && (strings.HasSuffix(e.Name(), ".crt") || strings.HasSuffix(e.Name(), ".pem")) {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	var certs []string
	seen := make(map[string]bool)
	for _, n := range names {
		raw, ok, err := h.ReadDataOptional("usr/local/share/ca-certificates/" + n)
		if err != nil || !ok {
			continue
		}
		for _, block := range pemCertRe.FindAllString(string(raw), -1) {
			lines := strings.Split(block, "\n")
			for i := range lines {
				lines[i] = strings.TrimSpace(lines[i])
			}
			norm := strings.Join(lines, "\n")
			if norm != "" && !seen[norm] {
				seen[norm] = true
				certs = append(certs, norm)
			}
		}
	}
	if len(certs) == 0 {
		return ""
	}
	return strings.Join(certs, "\n") + "\n"
}

func discoverSSSDConfig(h Host) string {
	raw, ok, err := h.ReadDataOptional("etc/sssd/sssd.conf")
	if err != nil || !ok {
		return ""
	}
	if strings.TrimSpace(string(raw)) == "" {
		return ""
	}
	return string(raw)
}
