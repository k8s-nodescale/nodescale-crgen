package crgen

import (
	"bytes"
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
)

// SpecMap returns the profile spec as the map Ansible hashes: the keys the
// profile-spec.yaml.j2 template renders, with empty kernelModules/sysctls
// always present as []/{}.
func (p ProfileSpec) SpecMap() map[string]any {
	m := map[string]any{
		"osUser":           p.OSUser,
		"osPasswordHash":   p.OSPasswordHash,
		"sshAuthorizedKey": p.SSHAuthorizedKey,
		"nicName":          p.NICName,
		"k8sVersion":       p.K8sVersion,
		"k8sMinorRepo":     p.K8sMinorRepo,
		"sysctls":          nonNilMap(p.Sysctls),
		"kernelModules":    nonNilStrings(p.KernelModules),
	}
	if p.OSUserUID > 0 {
		m["osUserUid"] = p.OSUserUID
	}
	if p.OSUserGID > 0 {
		m["osUserGid"] = p.OSUserGID
	}
	if p.OSUserGecos != "" {
		m["osUserGecos"] = p.OSUserGecos
	}
	if len(p.Users) > 0 {
		users := make([]map[string]any, 0, len(p.Users))
		for _, u := range p.Users {
			um := map[string]any{"name": u.Name}
			if u.UID > 0 {
				um["uid"] = u.UID
			}
			if u.GID > 0 {
				um["gid"] = u.GID
			}
			if u.Gecos != "" {
				um["gecos"] = u.Gecos
			}
			if u.Shell != "" {
				um["shell"] = u.Shell
			}
			if u.PasswordHash != "" {
				um["passwordHash"] = u.PasswordHash
			}
			if len(u.SSHAuthorizedKeys) > 0 {
				um["sshAuthorizedKeys"] = u.SSHAuthorizedKeys
			}
			users = append(users, um)
		}
		m["users"] = users
	}
	if len(p.SSHAllowedSources) > 0 {
		m["sshAllowedSources"] = p.SSHAllowedSources
	}
	if len(p.DNS) > 0 {
		m["dns"] = p.DNS
	}
	if len(p.NTPServers) > 0 {
		m["ntpServers"] = p.NTPServers
	}
	if p.Timezone != "" {
		m["timezone"] = p.Timezone
	}
	if p.SSSDConfigRef != nil {
		m["sssdConfigRef"] = refMap(p.SSSDConfigRef)
	}
	if len(p.SudoersGroups) > 0 {
		m["sudoersGroups"] = p.SudoersGroups
	}
	if len(p.AccessGroups) > 0 {
		m["accessGroups"] = p.AccessGroups
	}
	if p.CABundleRef != nil {
		m["caBundleRef"] = refMap(p.CABundleRef)
	}
	if p.CriToolsVersion != "" {
		m["criToolsVersion"] = p.CriToolsVersion
	}
	if p.K8sAptSource != "" {
		m["k8sAptSource"] = p.K8sAptSource
	}
	if p.K8sAptKeyURL != "" {
		m["k8sAptKeyUrl"] = p.K8sAptKeyURL
	}
	if p.Containerd != nil {
		c := map[string]any{
			"version":      p.Containerd.Version,
			"sandboxImage": p.Containerd.SandboxImage,
		}
		if p.Containerd.InsecureSkipVerify {
			c["insecureSkipVerify"] = true
		}
		if len(p.Containerd.Mirrors) > 0 {
			c["mirrors"] = p.Containerd.Mirrors
		}
		m["containerd"] = c
	}
	if p.Apt != nil {
		m["apt"] = map[string]any{"mirror": p.Apt.Mirror}
	}
	return m
}

func refMap(r *ConfigKeyRef) map[string]any {
	m := map[string]any{"name": r.Name, "key": r.Key}
	if r.Kind != "" {
		m["kind"] = r.Kind
	}
	if r.Namespace != "" {
		m["namespace"] = r.Namespace
	}
	return m
}

func nonNilStrings(in []string) []string {
	if in == nil {
		return []string{}
	}
	return in
}

func nonNilMap(in map[string]string) map[string]string {
	if in == nil {
		return map[string]string{}
	}
	return in
}

// CanonicalJSON produces the same bytes as Ansible's
// `to_nice_json` (Python json.dumps(indent=4, sort_keys=True)), which is what
// the profile name hash is computed over.
func CanonicalJSON(spec ProfileSpec) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "    ")
	if err := enc.Encode(spec.SpecMap()); err != nil {
		return nil, err
	}
	// json.Encoder appends a newline; Python's json.dumps does not.
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// SpecHash returns the first 8 hex chars of sha1(to_nice_json(spec)).
func SpecHash(spec ProfileSpec) (string, error) {
	raw, err := CanonicalJSON(spec)
	if err != nil {
		return "", err
	}
	sum := sha1.Sum(raw)
	return hex.EncodeToString(sum[:])[:8], nil
}

// ProfileName builds <cluster lower>-os-k<k8s digits>-c<containerd digits>-<hash>.
func ProfileName(clusterLower string, spec ProfileSpec) (string, error) {
	k8sDigits := versionDigits(spec.K8sVersion)
	containerdVersion := ""
	if spec.Containerd != nil {
		containerdVersion = spec.Containerd.Version
	}
	containerdDigits := versionDigits(containerdVersion)
	if k8sDigits == "" {
		return "", fmt.Errorf("cannot build profile name: k8sVersion %q has no version", spec.K8sVersion)
	}
	if containerdDigits == "" {
		return "", fmt.Errorf("cannot build profile name: containerd version %q has no version", containerdVersion)
	}
	hash, err := SpecHash(spec)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%s-os-k%s-c%s-%s", strings.ToLower(clusterLower), k8sDigits, containerdDigits, hash), nil
}

// versionDigits mirrors Ansible: split('-')[0] then remove '.'. E.g.
// 1.35.9-1.1 -> 1359, 2.2.1-0ubuntu1~24.04.3 -> 221.
func versionDigits(v string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return ""
	}
	if i := strings.IndexByte(v, '-'); i >= 0 {
		v = v[:i]
	}
	return strings.ReplaceAll(v, ".", "")
}
