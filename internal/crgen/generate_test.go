package crgen

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func fixture(t *testing.T, name string) string {
	t.Helper()
	p, err := filepath.Abs(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(p); err != nil {
		t.Fatalf("fixture %s: %v", name, err)
	}
	return p
}

func mustGenerate(t *testing.T, opts Options) *Manifest {
	t.Helper()
	m, err := Generate(opts)
	if err != nil {
		t.Fatalf("Generate(%+v): %v", opts, err)
	}
	return m
}

func TestVCDManifestFromFixture(t *testing.T) {
	m := mustGenerate(t, Options{
		Provider: "vcd",
		Template: "Ubuntu-24.04-ENG-Server",
		HostRoot: fixture(t, "vcd"),
	})
	if m.ProfileName != "kion-web-devx-os-k1359-c221-6d3d371c" {
		t.Fatalf("profile name = %q, want kion-web-devx-os-k1359-c221-6d3d371c", m.ProfileName)
	}
	if len(m.Warnings) != 0 {
		t.Fatalf("unexpected warnings: %v", m.Warnings)
	}
	if m.WorkerOrdinal != 5 || m.VMIPOffset != 0 {
		t.Fatalf("ordinal/offset = %d/%d, want 5/0", m.WorkerOrdinal, m.VMIPOffset)
	}

	ps := m.Profile.Spec
	if ps.OSUser != "kuberadm" || ps.OSUserUID != 1002 || ps.OSUserGID != 1003 || ps.OSUserGecos != "cluster admin" {
		t.Fatalf("unexpected os user fields: %+v", ps)
	}
	if ps.OSPasswordHash == "" || !strings.HasPrefix(ps.SSHAuthorizedKey, "ssh-ed25519 ") {
		t.Fatalf("password/key not derived: %+v", ps)
	}
	if got, want := ps.SSHAllowedSources, []string{"*@192.168.100.0/24", "*@176.99.242.168"}; !equalStrings(got, want) {
		t.Fatalf("sshAllowedSources = %v, want %v", got, want)
	}
	if ps.NICName != "ens192" {
		t.Fatalf("nicName = %q", ps.NICName)
	}
	if got, want := ps.DNS, []string{"77.88.8.8", "77.88.8.1"}; !equalStrings(got, want) {
		t.Fatalf("dns = %v, want %v", got, want)
	}
	if len(ps.NTPServers) != 0 {
		t.Fatalf("ntpServers = %v, want empty", ps.NTPServers)
	}
	if ps.K8sVersion != "1.35.9-1.1" || ps.K8sMinorRepo != "v1.35" || ps.CriToolsVersion != "1.35.0-1.1" {
		t.Fatalf("unexpected k8s fields: %+v", ps)
	}
	if ps.K8sAptSource != "" || ps.K8sAptKeyURL != "" {
		t.Fatalf("public k8s source should leave k8sAptSource/k8sAptKeyUrl empty: %q %q", ps.K8sAptSource, ps.K8sAptKeyURL)
	}
	if ps.Containerd == nil || ps.Containerd.Version != "2.2.1-0ubuntu1~24.04.3" || ps.Containerd.SandboxImage != "registry.k8s.io/pause:3.10.1" || ps.Containerd.InsecureSkipVerify || len(ps.Containerd.Mirrors) != 0 {
		t.Fatalf("unexpected containerd: %+v", ps.Containerd)
	}
	if ps.Apt == nil || ps.Apt.Mirror != "http://mirror.yandex.ru/ubuntu" {
		t.Fatalf("unexpected apt: %+v", ps.Apt)
	}
	if ps.Sysctls == nil || len(ps.Sysctls) != 0 {
		t.Fatalf("sysctls = %#v, want empty non-nil map", ps.Sysctls)
	}
	if ps.KernelModules == nil || len(ps.KernelModules) != 0 {
		t.Fatalf("kernelModules = %#v, want empty non-nil slice", ps.KernelModules)
	}

	pool := m.Pool
	if pool.Metadata.Name != "kion-web-devx" {
		t.Fatalf("pool name = %q", pool.Metadata.Name)
	}
	if pool.Spec.Replicas != 5 || pool.Spec.NamePrefix != "KION-WEB-DEVX" || pool.Spec.Provider != "vcd" || pool.Spec.ProfileRef != m.ProfileName {
		t.Fatalf("unexpected pool identity: %+v", pool.Spec)
	}
	if pool.Spec.VCD != nil || pool.Spec.VSphere != nil {
		t.Fatalf("placement must be commented examples only, got vcd=%+v vsphere=%+v", pool.Spec.VCD, pool.Spec.VSphere)
	}
	fl := pool.Spec.Flavor
	if fl.CPUs != 2 || fl.MemoryMB != 8192 || fl.OSDiskGB != 20 || fl.CoresPerSocket != 0 || fl.Template != "Ubuntu-24.04-ENG-Server" {
		t.Fatalf("unexpected flavor: %+v", fl)
	}
	if len(fl.Disks) != 2 {
		t.Fatalf("disks = %+v, want 2", fl.Disks)
	}
	if fl.Disks[0] != (DiskSpec{SizeGB: 10, Mount: "/var", BusType: "paravirtual", BusNumber: 1, UnitNumber: 0}) ||
		fl.Disks[1] != (DiskSpec{SizeGB: 40, Mount: "/var/lib", BusType: "paravirtual", BusNumber: 1, UnitNumber: 1}) {
		t.Fatalf("unexpected disks: %+v", fl.Disks)
	}
	ip := pool.Spec.IPPlan
	if ip.CIDR != "192.168.100.0/24" || ip.Gateway != "192.168.100.1" || ip.VMIPOffset != 0 || ip.DVMOffset != -3 || ip.IngressLB != 3 || ip.KubeAPILB != 2 ||
		ip.LBNodeOffset != 0 || ip.LBNodeCount != 0 || ip.MNodeOffset != 4 || ip.WNodeOffset != 7 || ip.MasterCount != 3 || ip.NodeCount != 10 {
		t.Fatalf("unexpected ipPlan: %+v", ip)
	}
	if pool.Spec.Join.Endpoint != "192.168.100.2:6443" {
		t.Fatalf("join endpoint = %q", pool.Spec.Join.Endpoint)
	}
	if pool.Spec.Join.Labels["node-role.kubernetes.io/worker"] != "" || len(pool.Spec.Join.Labels) != 1 {
		t.Fatalf("join labels = %v", pool.Spec.Join.Labels)
	}
	if pool.Spec.IngressPool == nil || len(pool.Spec.IngressPool) != 0 {
		t.Fatalf("ingressPool = %#v, want empty non-nil map", pool.Spec.IngressPool)
	}
}

func TestVSphereManifestFromFixture(t *testing.T) {
	m := mustGenerate(t, Options{
		Provider: "vsphere",
		Template: "noble-template_1.1.0_k8s",
		HostRoot: fixture(t, "vsphere"),
	})
	if m.ProfileName != "nscl-test-avntg-os-k12815-c1712-43bc7122" {
		t.Fatalf("profile name = %q, want nscl-test-avntg-os-k12815-c1712-43bc7122", m.ProfileName)
	}
	if len(m.Warnings) != 0 {
		t.Fatalf("unexpected warnings: %v", m.Warnings)
	}
	if m.WorkerOrdinal != 3 || m.VMIPOffset != 37 {
		t.Fatalf("ordinal/offset = %d/%d, want 3/37", m.WorkerOrdinal, m.VMIPOffset)
	}

	ps := m.Profile.Spec
	if got, want := ps.DNS, []string{"10.74.64.91", "10.73.1.45"}; !equalStrings(got, want) {
		t.Fatalf("dns = %v, want %v", got, want)
	}
	if got, want := ps.NTPServers, []string{"ntp1.mtscloud.local", "10.99.6.3", "10.97.6.3"}; !equalStrings(got, want) {
		t.Fatalf("ntpServers = %v, want %v", got, want)
	}
	if got, want := ps.SSHAllowedSources, []string{"*@10.97.6.219", "*@10.99.231.0/24", "*@10.99.96.64/26"}; !equalStrings(got, want) {
		t.Fatalf("sshAllowedSources = %v, want %v", got, want)
	}
	if ps.K8sVersion != "1.28.15-1.1" || ps.K8sMinorRepo != "v1.28" || ps.CriToolsVersion != "" {
		t.Fatalf("unexpected k8s fields: %+v", ps)
	}
	if ps.SSHAuthorizedKey != "ssh-ed25519  some ssh pub key here kion_k8s@support" {
		t.Fatalf("sshAuthorizedKey = %q, want the user-data value with its spacing", ps.SSHAuthorizedKey)
	}
	if ps.K8sAptSource != "https://nexus.services.mts.ru/repository/k8s.core.stable.v1.28" ||
		ps.K8sAptKeyURL != "https://nexus.services.mts.ru/repository/hosted-repokeys/apt-kubernetes-28/kubernetes-apt-keyring.gpg" {
		t.Fatalf("unexpected k8s apt fields: %q %q", ps.K8sAptSource, ps.K8sAptKeyURL)
	}
	if ps.Containerd == nil || ps.Containerd.Version != "1.7.12-0ubuntu4" || ps.Containerd.SandboxImage != "k8s.gcr.io/pause:3.5" ||
		!ps.Containerd.InsecureSkipVerify || len(ps.Containerd.Mirrors) != 8 {
		t.Fatalf("unexpected containerd: %+v", ps.Containerd)
	}
	if got := ps.Containerd.Mirrors["docker.io"]; !equalStrings(got, []string{"http://central-mirror.services.mts.ru"}) {
		t.Fatalf("docker.io mirror = %v", got)
	}
	if got, want := ps.Sysctls["net.netfilter.nf_conntrack_max"], "3145728"; got != want {
		t.Fatalf("sysctl = %q, want %q", got, want)
	}
	if got, want := ps.KernelModules, []string{"nf_conntrack"}; !equalStrings(got, want) {
		t.Fatalf("kernelModules = %v, want %v", got, want)
	}
	if ps.Apt == nil || ps.Apt.Mirror != "https://nexus.services.mts.ru/repository/ubuntu-noble" {
		t.Fatalf("unexpected apt: %+v", ps.Apt)
	}

	pool := m.Pool
	if pool.Metadata.Name != "nscl-test-avntg" || pool.Spec.NamePrefix != "nscl-test-avntg" || pool.Spec.Provider != "vsphere" || pool.Spec.Replicas != 3 {
		t.Fatalf("unexpected pool identity: %+v", pool.Spec)
	}
	if pool.Spec.VCD != nil || pool.Spec.VSphere != nil {
		t.Fatalf("placement must be commented examples only, got vcd=%+v vsphere=%+v", pool.Spec.VCD, pool.Spec.VSphere)
	}
	fl := pool.Spec.Flavor
	if fl.CPUs != 8 || fl.CoresPerSocket != 4 || fl.MemoryMB != 4096 || fl.OSDiskGB != 40 {
		t.Fatalf("unexpected flavor: %+v", fl)
	}
	if len(fl.Disks) != 2 ||
		fl.Disks[0] != (DiskSpec{SizeGB: 10, Mount: "/var", BusType: "paravirtual", BusNumber: 0, UnitNumber: 1}) ||
		fl.Disks[1] != (DiskSpec{SizeGB: 30, Mount: "/var/lib", BusType: "paravirtual", BusNumber: 0, UnitNumber: 2}) {
		t.Fatalf("unexpected disks: %+v", fl.Disks)
	}
	ip := pool.Spec.IPPlan
	if ip.CIDR != "10.99.96.64/26" || ip.Gateway != "10.99.96.65" || ip.VMIPOffset != 37 || ip.DVMOffset != 2 || ip.IngressLB != 0 || ip.KubeAPILB != 3 ||
		ip.LBNodeOffset != 5 || ip.LBNodeCount != 2 || ip.MNodeOffset != 7 || ip.WNodeOffset != 10 || ip.MasterCount != 3 || ip.NodeCount != 10 {
		t.Fatalf("unexpected ipPlan: %+v", ip)
	}
	if pool.Spec.Join.Endpoint != "10.99.96.104:6443" {
		t.Fatalf("join endpoint = %q", pool.Spec.Join.Endpoint)
	}
}

// TestKnownHashVector pins the Python-compatible to_nice_json/sha1 algorithm
// against the real vCD lab profile kion-web-devx-os-k1359-c221-6d3d371c.
func TestKnownHashVector(t *testing.T) {
	spec := ProfileSpec{
		OSUser:            "kuberadm",
		OSUserUID:         1002,
		OSUserGID:         1003,
		OSUserGecos:       "cluster admin",
		OSPasswordHash:    "$6$rounds=4096$TyWn5jiAIYSn3E5B$YS7fvT18WRaExilmZHzDiaqNZ4AQWuPYEzNF7bkZHzRP6UR7ftrA8kCZ83BkYH0vMVTiLwouUnCDOjucpyUET.",
		SSHAuthorizedKey:  "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIO5c1SWNox3/1aGrqt52TcXZJQ40YETWM2GSCM1tmwaR lab@kubernetes",
		SSHAllowedSources: []string{"*@192.168.100.0/24", "*@176.99.242.168"},
		NICName:           "ens192",
		DNS:               []string{"77.88.8.8", "77.88.8.1"},
		K8sVersion:        "1.35.9-1.1",
		K8sMinorRepo:      "v1.35",
		CriToolsVersion:   "1.35.0-1.1",
		Containerd: &ContainerdSpec{
			Version:      "2.2.1-0ubuntu1~24.04.3",
			SandboxImage: "registry.k8s.io/pause:3.10.1",
		},
		Apt:           &AptSpec{Mirror: "http://mirror.yandex.ru/ubuntu"},
		Sysctls:       map[string]string{},
		KernelModules: []string{},
	}
	raw, err := CanonicalJSON(spec)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.HasSuffix(raw, []byte("\n")) {
		t.Fatalf("CanonicalJSON must not have trailing newline")
	}
	if !bytes.Contains(raw, []byte(`"kernelModules": []`)) || !bytes.Contains(raw, []byte(`"sysctls": {}`)) {
		t.Fatalf("CanonicalJSON must preserve empty kernelModules/sysctls:\n%s", raw)
	}
	hash, err := SpecHash(spec)
	if err != nil {
		t.Fatal(err)
	}
	if hash != "6d3d371c" {
		t.Fatalf("hash = %q, want 6d3d371c", hash)
	}
	name, err := ProfileName("KION-WEB-DEVX", spec)
	if err != nil {
		t.Fatal(err)
	}
	if name != "kion-web-devx-os-k1359-c221-6d3d371c" {
		t.Fatalf("profile name = %q", name)
	}
}

func TestOverridesAndNegativeOffsets(t *testing.T) {
	replicas := int32(7)
	offset := 12
	m := mustGenerate(t, Options{
		Provider:   "vcd",
		Template:   "Ubuntu-24.04-ENG-Server",
		HostRoot:   fixture(t, "vcd"),
		Replicas:   &replicas,
		VMIPOffset: &offset,
	})
	if m.Pool.Spec.Replicas != 7 || m.Pool.Spec.IPPlan.VMIPOffset != 12 {
		t.Fatalf("overrides not applied: replicas=%d offset=%d", m.Pool.Spec.Replicas, m.Pool.Spec.IPPlan.VMIPOffset)
	}
	if m.ProfileName != "kion-web-devx-os-k1359-c221-6d3d371c" {
		t.Fatalf("profile name changed by pool overrides: %q", m.ProfileName)
	}

	neg := -1
	if _, err := Generate(Options{Provider: "vcd", Template: "t", HostRoot: fixture(t, "vcd"), VMIPOffset: &neg}); err == nil || !strings.Contains(err.Error(), "--vm-ip-offset") {
		t.Fatalf("negative override error = %v, want clear --vm-ip-offset error", err)
	}

	tmp := t.TempDir()
	copyTree(t, fixture(t, "vcd"), tmp)
	if err := os.WriteFile(filepath.Join(tmp, "etc/hostname"), []byte("KION-WEB-DEVX-wrk-01\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "etc/hosts"), []byte("192.168.100.6 kion-web-devx-wrk-01\n192.168.100.4 kion-web-devx-mst-01\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "etc/netplan/01-netplan.yaml"), []byte("network: {version: 2, ethernets: { ens192: {addresses: [192.168.100.6/24]}}}\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(tmp, "etc/netplan/99-netcfg-vmware.yaml")); err != nil {
		t.Fatal(err)
	}
	if _, err := Generate(Options{Provider: "vcd", Template: "t", HostRoot: tmp}); err == nil || !strings.Contains(err.Error(), "computed vmIPOffset is negative") {
		t.Fatalf("computed negative offset error = %v, want clear computed-negative error", err)
	}
}

func TestResolvesAbsoluteSymlinksWithinHostRoot(t *testing.T) {
	tmp := t.TempDir()
	copyTree(t, fixture(t, "vcd"), tmp)
	instDir := filepath.Join(tmp, "var/lib/cloud/instances/KION-WEB-DEVX-wrk-05-e80a2430")
	if err := os.MkdirAll(instDir, 0755); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(tmp, "var/lib/cloud/instance/user-data.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(instDir, "user-data.txt"), data, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(filepath.Join(tmp, "var/lib/cloud/instance")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/var/lib/cloud/instances/KION-WEB-DEVX-wrk-05-e80a2430", filepath.Join(tmp, "var/lib/cloud/instance")); err != nil {
		t.Fatal(err)
	}
	m := mustGenerate(t, Options{
		Provider: "vcd",
		Template: "Ubuntu-24.04-ENG-Server",
		HostRoot: tmp,
	})
	if m.ProfileName != "kion-web-devx-os-k1359-c221-6d3d371c" {
		t.Fatalf("profile name across absolute symlink = %q, want kion-web-devx-os-k1359-c221-6d3d371c", m.ProfileName)
	}
	if m.Profile.Spec.OSUser != "kuberadm" || m.Profile.Spec.OSPasswordHash == "" {
		t.Fatalf("unexpected profile identity through symlink: %+v", m.Profile.Spec)
	}
	if len(m.Warnings) != 0 {
		t.Fatalf("unexpected warnings: %v", m.Warnings)
	}
}

func TestFallbackIgnoresEmptyAuthorizedKeysAndLockedHash(t *testing.T) {
	tmp := t.TempDir()
	copyTree(t, fixture(t, "vcd"), tmp)
	if err := os.RemoveAll(filepath.Join(tmp, "var/lib/cloud")); err != nil {
		t.Fatal(err)
	}
	passwd, err := os.ReadFile(filepath.Join(tmp, "etc/passwd"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "etc/passwd"), append([]byte("ubuntu:x:1000:1000:Ubuntu:/home/ubuntu:/bin/bash\n"), passwd...), 0644); err != nil {
		t.Fatal(err)
	}
	shadow, err := os.ReadFile(filepath.Join(tmp, "etc/shadow"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "etc/shadow"), append([]byte("ubuntu:!:20801:0:99999:7:::\n"), shadow...), 0640); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(tmp, "home/ubuntu/.ssh"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "home/ubuntu/.ssh/authorized_keys"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	m := mustGenerate(t, Options{Provider: "vcd", Template: "Ubuntu-24.04-ENG-Server", HostRoot: tmp})
	if m.Profile.Spec.OSUser != "kuberadm" {
		t.Fatalf("fallback chose osUser %q, want kuberadm", m.Profile.Spec.OSUser)
	}
	if m.ProfileName != "kion-web-devx-os-k1359-c221-6d3d371c" {
		t.Fatalf("fallback profile name = %q", m.ProfileName)
	}
}

func TestWarnsWhenNotHighestWorker(t *testing.T) {
	tmp := t.TempDir()
	copyTree(t, fixture(t, "vsphere"), tmp)
	if err := os.WriteFile(filepath.Join(tmp, "etc/hostname"), []byte("nscl-test-avntg-wrk-01\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "etc/hosts"), []byte(
		"10.99.96.108 nscl-test-avntg-mst-01\n"+
			"10.99.96.111 nscl-test-avntg-wrk-01\n"+
			"10.99.96.113 nscl-test-avntg-wrk-03\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "etc/netplan/01-netplan.yaml"), []byte(
		"network: {version: 2, ethernets: { ens192: {addresses: [10.99.96.111/26]}}}\n"), 0644); err != nil {
		t.Fatal(err)
	}
	m := mustGenerate(t, Options{Provider: "vsphere", Template: "t", HostRoot: tmp})
	if m.Pool.Spec.Replicas != 1 {
		t.Fatalf("replicas = %d, want current node ordinal 1", m.Pool.Spec.Replicas)
	}
	found := false
	for _, w := range m.Warnings {
		if strings.Contains(w, "higher worker ordinal (-wrk-03)") && strings.Contains(w, "--replicas 3") {
			found = true
		}
	}
	if !found {
		t.Fatalf("missing higher-worker warning: %v", m.Warnings)
	}
}

func TestValidationErrors(t *testing.T) {
	if _, err := Generate(Options{Template: "t", HostRoot: fixture(t, "vcd")}); err == nil || !strings.Contains(err.Error(), "--provider") {
		t.Fatalf("missing provider error = %v", err)
	}
	if _, err := Generate(Options{Provider: "nope", Template: "t", HostRoot: fixture(t, "vcd")}); err == nil || !strings.Contains(err.Error(), "unsupported --provider") {
		t.Fatalf("bad provider error = %v", err)
	}
	if _, err := Generate(Options{Provider: "vcd", HostRoot: fixture(t, "vcd")}); err == nil || !strings.Contains(err.Error(), "--template") {
		t.Fatalf("missing template error = %v", err)
	}
}

func TestGatewayExtractionForms(t *testing.T) {
	// Legacy netplan gateway4.
	tmp := t.TempDir()
	copyTree(t, fixture(t, "vcd"), tmp)
	err := os.WriteFile(filepath.Join(tmp, "etc/netplan/01-netplan.yaml"), []byte(
		"network:\n  version: 2\n  ethernets:\n    ens192:\n      addresses: [192.168.100.11/24]\n      gateway4: 192.168.100.1\n      nameservers:\n        addresses: [77.88.8.8]\n"), 0644)
	if err != nil {
		t.Fatal(err)
	}
	m := mustGenerate(t, Options{Provider: "vcd", Template: "t", HostRoot: tmp})
	if m.Pool.Spec.IPPlan.Gateway != "192.168.100.1" {
		t.Fatalf("legacy gateway4 = %q, want 192.168.100.1", m.Pool.Spec.IPPlan.Gateway)
	}

	// Explicit 0.0.0.0/0 route form.
	tmp = t.TempDir()
	copyTree(t, fixture(t, "vsphere"), tmp)
	err = os.WriteFile(filepath.Join(tmp, "etc/netplan/01-netplan.yaml"), []byte(
		"network:\n  version: 2\n  ethernets:\n    ens192:\n      addresses: [10.99.96.113/26]\n      routes:\n        - to: 0.0.0.0/0\n          via: 10.99.96.65\n      nameservers:\n        addresses: [10.74.64.91]\n"), 0644)
	if err != nil {
		t.Fatal(err)
	}
	m = mustGenerate(t, Options{Provider: "vsphere", Template: "t", HostRoot: tmp})
	if m.Pool.Spec.IPPlan.Gateway != "10.99.96.65" {
		t.Fatalf("0.0.0.0/0 gateway = %q, want 10.99.96.65", m.Pool.Spec.IPPlan.Gateway)
	}

	// Missing default gateway: warn and leave the field empty.
	tmp = t.TempDir()
	copyTree(t, fixture(t, "vcd"), tmp)
	err = os.WriteFile(filepath.Join(tmp, "etc/netplan/01-netplan.yaml"), []byte(
		"network: {version: 2, ethernets: { ens192: {addresses: [192.168.100.11/24], nameservers: {addresses: [77.88.8.8]}}}}\n"), 0644)
	if err != nil {
		t.Fatal(err)
	}
	m = mustGenerate(t, Options{Provider: "vcd", Template: "t", HostRoot: tmp})
	if m.Pool.Spec.IPPlan.Gateway != "" {
		t.Fatalf("missing gateway = %q, want empty", m.Pool.Spec.IPPlan.Gateway)
	}
	found := false
	for _, w := range m.Warnings {
		if strings.Contains(w, "no IPv4 default gateway found") {
			found = true
		}
	}
	if !found {
		t.Fatalf("missing no-gateway warning: %v", m.Warnings)
	}
}

func TestDerivesK8sAptKeyURLFromAptSource(t *testing.T) {
	got := discoverK8sAptKeyURL("", "https://nexus.services.mts.ru/repository/k8s.core.stable.v1.28", "1.28.15-1.1")
	want := "https://nexus.services.mts.ru/repository/hosted-repokeys/apt-kubernetes-28/kubernetes-apt-keyring.gpg"
	if got != want {
		t.Fatalf("derived key URL = %q, want %q", got, want)
	}
	got = discoverK8sAptKeyURL("", "https://nexus.services.mts.ru/repository/k8s.core.stable.v1.35", "1.35.6-1.1")
	want = "https://nexus.services.mts.ru/repository/hosted-repokeys/apt-kubernetes-35/kubernetes-apt-keyring.gpg"
	if got != want {
		t.Fatalf("derived key URL = %q, want %q", got, want)
	}
	if got := discoverK8sAptKeyURL("", "https://pkgs.k8s.io/core:/stable:/v1.28/deb", "1.28.15-1.1"); got != "" {
		t.Fatalf("public source key URL = %q, want empty", got)
	}
}

func TestResolvesNetplanMatchedNIC(t *testing.T) {
	tmp := t.TempDir()
	copyTree(t, fixture(t, "vsphere"), tmp)
	// Old vSphere metadata wrote the netplan map key as "nics" with
	// match.name: ens*; the real host interface is ens192.
	if err := os.WriteFile(filepath.Join(tmp, "etc/netplan/01-netplan.yaml"), []byte(
		"network:\n  version: 2\n  ethernets:\n    nics:\n      match:\n        name: ens*\n      dhcp4: no\n      addresses: [10.99.96.113/26]\n      gateway4: 10.99.96.65\n      nameservers:\n        addresses: [10.74.64.91, 10.73.1.45]\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(tmp, "sys/class/net/ens192"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(tmp, "sys/class/net/lo"), 0755); err != nil {
		t.Fatal(err)
	}
	m := mustGenerate(t, Options{Provider: "vsphere", Template: "t", HostRoot: tmp})
	if got := m.Profile.Spec.NICName; got != "ens192" {
		t.Fatalf("nicName = %q, want ens192", got)
	}
	if got := m.Pool.Spec.IPPlan.Gateway; got != "10.99.96.65" {
		t.Fatalf("gateway = %q, want 10.99.96.65", got)
	}
}

func TestRenderYAMLShapeAndDeterminism(t *testing.T) {
	opts := Options{Provider: "vcd", Template: "Ubuntu-24.04-ENG-Server", HostRoot: fixture(t, "vcd")}
	m1 := mustGenerate(t, opts)
	out1, err := m1.RenderYAML()
	if err != nil {
		t.Fatal(err)
	}
	m2 := mustGenerate(t, opts)
	out2, err := m2.RenderYAML()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out1, out2) {
		t.Fatalf("manifest output is not deterministic")
	}
	if strings.Contains(string(out1), "namespace:") {
		t.Fatalf("cluster-scoped CRs must not carry metadata.namespace:\n%s", out1)
	}
	if !strings.HasPrefix(string(out1), "apiVersion:") {
		t.Fatalf("manifest must start with YAML, not warnings:\n%s", out1)
	}
	if !strings.Contains(string(out1), "\n# WARNING: edit these vcd placement fields") {
		t.Fatalf("warnings must be YAML comments at the end:\n%s", out1)
	}
	if !strings.Contains(string(out1), "kernelModules: []") || !strings.Contains(string(out1), "sysctls: {}") || !strings.Contains(string(out1), "ingressPool: {}") {
		t.Fatalf("expected empty []/{ } fields in YAML:\n%s", out1)
	}

	dec := yaml.NewDecoder(bytes.NewReader(out1))
	var docs []map[string]any
	for {
		var doc map[string]any
		err := dec.Decode(&doc)
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("decode YAML: %v\n%s", err, out1)
		}
		docs = append(docs, doc)
	}
	if len(docs) != 2 {
		t.Fatalf("documents = %d, want 2", len(docs))
	}
	if docs[0]["kind"] != "K8sWorkerProfile" || docs[1]["kind"] != "K8sWorkerPool" {
		t.Fatalf("document order/kinds wrong: %v %v", docs[0]["kind"], docs[1]["kind"])
	}
	meta, _ := docs[0]["metadata"].(map[string]any)
	if _, ok := meta["namespace"]; ok {
		t.Fatalf("profile metadata has namespace")
	}
	spec, _ := docs[0]["spec"].(map[string]any)
	if _, ok := spec["kernelModules"].([]any); !ok {
		t.Fatalf("profile kernelModules not a YAML list: %#v", spec["kernelModules"])
	}
	if _, ok := spec["sysctls"].(map[string]any); !ok {
		t.Fatalf("profile sysctls not a YAML map: %#v", spec["sysctls"])
	}
	poolMeta, _ := docs[1]["metadata"].(map[string]any)
	if _, ok := poolMeta["namespace"]; ok {
		t.Fatalf("pool metadata has namespace")
	}
	poolSpec, _ := docs[1]["spec"].(map[string]any)
	if _, ok := poolSpec["ingressPool"].(map[string]any); !ok {
		t.Fatalf("pool ingressPool not a YAML map: %#v", poolSpec["ingressPool"])
	}
	for _, forbidden := range []string{"tokenTTL", "scaleDown", "capacity", "bootstrap"} {
		if _, ok := poolSpec[forbidden]; ok {
			t.Fatalf("pool spec unexpectedly contains %q", forbidden)
		}
	}
}

func TestPlacementPlaceholdersAreCommented(t *testing.T) {
	vsphere := mustGenerate(t, Options{Provider: "vsphere", Template: "noble-template_1.1.0_k8s", HostRoot: fixture(t, "vsphere")})
	out, err := vsphere.RenderYAML()
	if err != nil {
		t.Fatal(err)
	}
	text := string(out)
	for _, want := range []string{
		"  vsphere:\n",
		"    datacenter: #99AVNTG-KION  # EXAMPLE ONLY: replace with the real vCenter datacenter name\n",
		"    cluster: #99_6248R-01-KION  # EXAMPLE ONLY: replace with the real vSphere compute cluster\n",
		"    datastore: #99DOR01-KION_6248R-01-KION_SSD_16TB_L05  # EXAMPLE ONLY: replace with the real vSphere datastore\n",
		"    folder: #\"/K8S Infrastructure/K8s-WEB-STAGE-AVNTG\"  # EXAMPLE ONLY: replace with the real vSphere VM folder path\n",
		"    network: #S_K8s_WEB  # EXAMPLE ONLY: replace with the real vSphere port group\n",
		"    host: #99sl201-kion-04.mtscloud.local  # EXAMPLE ONLY: OPTIONAL ESXi host pin; leave empty/omit to let vCenter choose any host in the cluster; setting it pins new workers and narrows capacity pre-flight to this host (existing workers are not moved)\n",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("generated manifest missing %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "\n    datacenter: 99AVNTG-KION\n") {
		t.Fatalf("vsphere placeholder must not be an active value:\n%s", text)
	}

	vcd := mustGenerate(t, Options{Provider: "vcd", Template: "Ubuntu-24.04-ENG-Server", HostRoot: fixture(t, "vcd")})
	out, err = vcd.RenderYAML()
	if err != nil {
		t.Fatal(err)
	}
	text = string(out)
	for _, want := range []string{
		"  vcd:\n",
		"    org: #My-Org-Name  # EXAMPLE ONLY: replace with the real vCD organization\n",
		"    orgNetwork: #routed-k8s-net  # EXAMPLE ONLY: replace with the real vCD org network\n",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("generated manifest missing %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "\n    org: My-Org-Name\n") {
		t.Fatalf("vcd placeholder must not be an active value:\n%s", text)
	}
}

func TestWarningsListPlacementFields(t *testing.T) {
	m := mustGenerate(t, Options{Provider: "vsphere", Template: "tpl", HostRoot: fixture(t, "vsphere")})
	w := m.FormatWarnings()
	if !strings.Contains(w, "WARNING: edit these vsphere placement fields") {
		t.Fatalf("missing manual edit warning:\n%s", w)
	}
	for _, field := range []string{
		"spec.vsphere.datacenter", "spec.vsphere.cluster", "spec.vsphere.datastore",
		"spec.vsphere.folder", "spec.vsphere.network", "spec.vsphere.host", "spec.flavor.template",
	} {
		if !strings.Contains(w, field) {
			t.Fatalf("warning missing %s:\n%s", field, w)
		}
	}
	if strings.Contains(w, "REPLACE_ME") {
		t.Fatalf("warning uses REPLACE_ME:\n%s", w)
	}
	if !strings.Contains(w, "spec.vsphere.host is OPTIONAL") {
		t.Fatalf("warning does not explain optional vsphere.host:\n%s", w)
	}
}

func writeTestFile(t *testing.T, root, rel, body string) {
	t.Helper()
	p := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestSkipsBaselineLocalUserAndPreservesIDs(t *testing.T) {
	tmp := t.TempDir()
	copyTree(t, fixture(t, "vsphere"), tmp)
	const (
		kuberHash = "$6$rounds=4096$MjxA32FWfkKWce6M$lLkqKC0WoVJb2ODYMskDJYzyNWQwxXXQlGSAN3TKiypnv1YEe9ut6gZj207M21baIAxFGZsvfjkE0JYgKwuw61"
		localHash = "$6$rounds=4096$LocalHash$abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
		kuberKey  = "ssh-ed25519  some ssh pub key here kion_k8s@support"
		localKey  = "ssh-ed25519 AAAALOCAL local@example.com"
	)
	writeTestFile(t, tmp, "etc/passwd",
		"root:x:0:0:root:/root:/bin/bash\n"+
			"local:x:1002:1003:Local Admin:/home/local:/bin/bash\n"+
			"kuberadm:x:1003:1004:cluster admin:/home/kuberadm:/bin/bash\n")
	writeTestFile(t, tmp, "etc/shadow",
		"root:!*:20000:0:99999:7:::\n"+
			"local:"+localHash+":20000:0:99999:7:::\n"+
			"kuberadm:"+kuberHash+":20000:0:99999:7:::\n")
	writeTestFile(t, tmp, "var/lib/cloud/instance/user-data.txt",
		"#cloud-config\nusers:\n"+
			"  - name: local\n    uid: 1002\n    lock_passwd: false\n    passwd: "+localHash+"\n    ssh_authorized_keys:\n      - "+localKey+"\n"+
			"  - name: kuberadm\n    gecos: \"cluster admin\"\n    uid: 1003\n    lock_passwd: false\n    passwd: "+kuberHash+"\n    ssh_authorized_keys:\n      - "+kuberKey+"\n"+
			"runcmd:\n  - |\n    if true; then\n      mirror=\"https://nexus.services.mts.ru/repository/ubuntu-noble\"\n      k8s_key_url=\"https://nexus.services.mts.ru/repository/hosted-repokeys/apt-kubernetes-28/kubernetes-apt-keyring.gpg\"\n      for src in *@10.97.6.219 *@10.99.231.0/24 *@10.99.96.64/26 ; do\n        echo \"$src\"\n      done\n    fi\n")
	writeTestFile(t, tmp, "home/local/.ssh/authorized_keys", localKey+"\n")

	m := mustGenerate(t, Options{Provider: "vsphere", Template: "t", HostRoot: tmp})
	ps := m.Profile.Spec
	if ps.OSUser != "kuberadm" || ps.OSUserUID != 1003 || ps.OSUserGID != 1004 || ps.OSUserGecos != "cluster admin" {
		t.Fatalf("primary account drifted: user=%q uid=%d gid=%d gecos=%q", ps.OSUser, ps.OSUserUID, ps.OSUserGID, ps.OSUserGecos)
	}
	if ps.OSPasswordHash != kuberHash || ps.SSHAuthorizedKey != kuberKey {
		t.Fatalf("primary credentials changed: hash=%q key=%q", ps.OSPasswordHash, ps.SSHAuthorizedKey)
	}
	if len(ps.Users) != 0 {
		t.Fatalf("single eligible account should keep the legacy fields only, got users=%+v", ps.Users)
	}
	foundSkip := false
	for _, w := range m.Warnings {
		if strings.Contains(w, `skipping baseline local user "local"`) {
			foundSkip = true
		}
		if strings.Contains(w, "requires the multi-user") {
			t.Fatalf("single eligible account emitted a multi-user warning: %v", m.Warnings)
		}
	}
	if !foundSkip {
		t.Fatalf("missing skipped-local warning: %v", m.Warnings)
	}
}

func TestExtractsAllLocalUsersWithCredentials(t *testing.T) {
	tmp := t.TempDir()
	copyTree(t, fixture(t, "vsphere"), tmp)
	const (
		kuberHash = "$6$rounds=4096$MjxA32FWfkKWce6M$lLkqKC0WoVJb2ODYMskDJYzyNWQwxXXQlGSAN3TKiypnv1YEe9ut6gZj207M21baIAxFGZsvfjkE0JYgKwuw61"
		opsHash   = "$6$rounds=4096$OpsHash$abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
		nokeyHash = "$6$rounds=4096$NoKeyHash$abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
		kuberKey  = "ssh-ed25519  some ssh pub key here kion_k8s@support"
		opsKey    = "ssh-ed25519 AAAAOPS ops@example.com"
		keyOnly   = "ssh-ed25519 AAAAKEYONLY keyonly@example.com"
	)
	writeTestFile(t, tmp, "etc/passwd",
		"root:x:0:0:root:/root:/bin/bash\n"+
			"local:x:1002:1003:Local Admin:/home/local:/bin/bash\n"+
			"sysuser:x:999:999:System:/home/sysuser:/bin/bash\n"+
			"kuberadm:x:1003:1004:cluster admin:/home/kuberadm:/bin/bash\n"+
			"ops:x:1004:1005:Operations:/home/ops:/bin/bash\n"+
			"nokey:x:1005:1006:No Key:/home/nokey:/bin/bash\n"+
			"keyonly:x:1006:1007:Key Only:/home/keyonly:/bin/bash\n"+
			"nocreds:x:1007:1008:No Credentials:/home/nocreds:/bin/bash\n"+
			"nologin:x:1009:1010:No Login:/home/nologin:/usr/sbin/nologin\n")
	writeTestFile(t, tmp, "etc/shadow",
		"root:!*:20000:0:99999:7:::\n"+
			"local:"+opsHash+":20000:0:99999:7:::\n"+
			"sysuser:"+opsHash+":20000:0:99999:7:::\n"+
			"kuberadm:"+kuberHash+":20000:0:99999:7:::\n"+
			"ops:"+opsHash+":20000:0:99999:7:::\n"+
			"nokey:"+nokeyHash+":20000:0:99999:7:::\n"+
			"keyonly:!:20000:0:99999:7:::\n"+
			"nocreds:!:20000:0:99999:7:::\n"+
			"nologin:"+opsHash+":20000:0:99999:7:::\n")
	writeTestFile(t, tmp, "var/lib/cloud/instance/user-data.txt",
		"#cloud-config\nusers:\n"+
			"  - name: local\n    uid: 1002\n    lock_passwd: false\n    passwd: "+opsHash+"\n    ssh_authorized_keys:\n      - ssh-ed25519 AAAALOCAL local@example.com\n"+
			"  - name: kuberadm\n    gecos: \"cluster admin\"\n    uid: 1003\n    lock_passwd: false\n    passwd: "+kuberHash+"\n    ssh_authorized_keys:\n      - "+kuberKey+"\n"+
			"runcmd:\n  - |\n    if true; then\n      mirror=\"https://nexus.services.mts.ru/repository/ubuntu-noble\"\n      k8s_key_url=\"https://nexus.services.mts.ru/repository/hosted-repokeys/apt-kubernetes-28/kubernetes-apt-keyring.gpg\"\n      for src in *@10.97.6.219 *@10.99.231.0/24 *@10.99.96.64/26 ; do\n        echo \"$src\"\n      done\n    fi\n")
	writeTestFile(t, tmp, "home/kuberadm/.ssh/authorized_keys", kuberKey+"\n")
	writeTestFile(t, tmp, "home/ops/.ssh/authorized_keys", opsKey+"\n")
	writeTestFile(t, tmp, "home/keyonly/.ssh/authorized_keys", keyOnly+"\n")
	writeTestFile(t, tmp, "home/nokey/.ssh/authorized_keys", "")

	m := mustGenerate(t, Options{Provider: "vsphere", Template: "t", HostRoot: tmp})
	ps := m.Profile.Spec
	if ps.OSUser != "kuberadm" || ps.OSUserUID != 1003 || ps.OSUserGID != 1004 {
		t.Fatalf("legacy primary = %q uid=%d gid=%d, want kuberadm 1003:1004", ps.OSUser, ps.OSUserUID, ps.OSUserGID)
	}
	wantNames := []string{"kuberadm", "ops", "nokey", "keyonly"}
	if len(ps.Users) != len(wantNames) {
		t.Fatalf("users = %+v, want %v", ps.Users, wantNames)
	}
	wantUID := map[string]int32{"kuberadm": 1003, "ops": 1004, "nokey": 1005, "keyonly": 1006}
	wantGID := map[string]int32{"kuberadm": 1004, "ops": 1005, "nokey": 1006, "keyonly": 1007}
	for i, u := range ps.Users {
		if u.Name != wantNames[i] {
			t.Fatalf("users[%d] = %q, want %q (%+v)", i, u.Name, wantNames[i], ps.Users)
		}
		if u.UID != wantUID[u.Name] || u.GID != wantGID[u.Name] {
			t.Fatalf("%s uid:gid = %d:%d, want %d:%d", u.Name, u.UID, u.GID, wantUID[u.Name], wantGID[u.Name])
		}
		if u.Name == "kuberadm" && (u.PasswordHash != kuberHash || len(u.SSHAuthorizedKeys) != 1 || u.SSHAuthorizedKeys[0] != kuberKey) {
			t.Fatalf("kuberadm credentials = %+v", u)
		}
		if u.Name == "ops" && (u.PasswordHash != opsHash || len(u.SSHAuthorizedKeys) != 1 || u.SSHAuthorizedKeys[0] != opsKey) {
			t.Fatalf("ops credentials = %+v", u)
		}
		if u.Name == "nokey" && (u.PasswordHash != nokeyHash || len(u.SSHAuthorizedKeys) != 0) {
			t.Fatalf("nokey credentials = %+v", u)
		}
		if u.Name == "keyonly" && (u.PasswordHash != "!" || len(u.SSHAuthorizedKeys) != 1 || u.SSHAuthorizedKeys[0] != keyOnly) {
			t.Fatalf("keyonly credentials = %+v", u)
		}
	}
	if m.ProfileName == "nscl-test-avntg-os-k12815-c1712-43bc7122" {
		t.Fatalf("multi-user profile kept the single-user name/hash")
	}
	out, err := m.RenderYAML()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), "users:\n") || !strings.Contains(string(out), "name: keyonly") {
		t.Fatalf("rendered profile lacks users list:\n%s", out)
	}
	for _, absent := range []string{"name: local", "name: nocreds", "name: nologin", "name: sysuser"} {
		if strings.Contains(string(out), absent) {
			t.Fatalf("rendered profile unexpectedly contains %q:\n%s", absent, out)
		}
	}
	joined := strings.Join(m.Warnings, "\n")
	for _, want := range []string{
		`skipping baseline local user "local"`,
		"profile carries 4 local users",
		"no usable password hash in /etc/shadow and no SSH key",
		"the profile carries its SSH key only",
		"the profile carries its password hash only",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("warnings missing %q:\n%s", want, joined)
		}
	}
}

func TestErrorsWhenOnlyBaselineUserHasCredentials(t *testing.T) {
	tmp := t.TempDir()
	copyTree(t, fixture(t, "vsphere"), tmp)
	const hash = "$6$rounds=4096$LocalHash$abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	writeTestFile(t, tmp, "etc/passwd",
		"root:x:0:0:root:/root:/bin/bash\n"+
			"local:x:1002:1003:Local Admin:/home/local:/bin/bash\n")
	writeTestFile(t, tmp, "etc/shadow",
		"root:!*:20000:0:99999:7:::\n"+
			"local:"+hash+":20000:0:99999:7:::\n")
	writeTestFile(t, tmp, "home/local/.ssh/authorized_keys", "ssh-ed25519 AAAALOCAL local@example.com\n")
	if _, err := Generate(Options{Provider: "vsphere", Template: "t", HostRoot: tmp}); err == nil || !strings.Contains(err.Error(), "no local login user") {
		t.Fatalf("Generate error = %v, want no-local-login-user error", err)
	}
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func copyTree(t *testing.T, src, dst string) {
	t.Helper()
	err := filepath.WalkDir(src, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0755)
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		return os.WriteFile(target, raw, 0644)
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestCorpArtifactsAndProfileFields(t *testing.T) {
	tmp := t.TempDir()
	copyTree(t, fixture(t, "vsphere"), tmp)
	writeFile := func(rel, body string) {
		p := filepath.Join(tmp, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	writeFile("etc/timezone", "Europe/Moscow\n")
	writeFile("etc/sudoers.d/0000-dl-unixauth-l2paas", "%0000-dl-unixauth-l2paas ALL=(ALL:ALL) NOPASSWD: ALL\n")
	writeFile("etc/security/access.conf", "+:kuberadm:ALL\n+:unixmws:ALL\n+:0000 G Unix Admin:ALL\n-:ALL:ALL\n")
	writeFile("etc/sssd/sssd.conf", "[sssd]\nservices = nss, pam\ndomains = MSKMTS\n")
	cert := "-----BEGIN CERTIFICATE-----\nMIIBszCCAVmgAwIBAgIUTEST\n-----END CERTIFICATE-----\n"
	writeFile("usr/local/share/ca-certificates/class2rootG2.crt", cert)

	m := mustGenerate(t, Options{
		Provider:      "vsphere",
		Template:      "noble-template_1.1.0_k8s",
		HostRoot:      tmp,
		CorpPrefix:    "k8s-99-kion-puma",
		CorpNamespace: "nodescale-system",
	})
	ps := m.Profile.Spec
	if ps.Timezone != "Europe/Moscow" {
		t.Fatalf("timezone = %q", ps.Timezone)
	}
	if !equalStrings(ps.SudoersGroups, []string{"0000-dl-unixauth-l2paas"}) {
		t.Fatalf("sudoersGroups = %v", ps.SudoersGroups)
	}
	if !equalStrings(ps.AccessGroups, []string{"unixmws", "0000 G Unix Admin"}) {
		t.Fatalf("accessGroups = %v", ps.AccessGroups)
	}
	if ps.CABundleRef == nil || ps.CABundleRef.Kind != "ConfigMap" || ps.CABundleRef.Name != "k8s-99-kion-puma-ca-bundle" || ps.CABundleRef.Namespace != "nodescale-system" || ps.CABundleRef.Key != "ca-bundle.pem" {
		t.Fatalf("caBundleRef = %+v", ps.CABundleRef)
	}
	if ps.SSSDConfigRef == nil || ps.SSSDConfigRef.Kind != "Secret" || ps.SSSDConfigRef.Name != "k8s-99-kion-puma-sssd" || ps.SSSDConfigRef.Key != "sssd.conf" {
		t.Fatalf("sssdConfigRef = %+v", ps.SSSDConfigRef)
	}
	if m.CABundleConfigMap == nil || m.CABundleConfigMap.Metadata.Namespace != "nodescale-system" {
		t.Fatalf("ca configmap = %+v", m.CABundleConfigMap)
	}
	if m.SSSDSecret == nil || m.SSSDSecret.StringData["sssd.conf"] == "" {
		t.Fatalf("sssd secret = %+v", m.SSSDSecret)
	}
	if len(m.Warnings) != 0 {
		t.Fatalf("unexpected warnings with --corp: %v", m.Warnings)
	}
	out, err := m.RenderYAML()
	if err != nil {
		t.Fatal(err)
	}
	dec := yaml.NewDecoder(bytes.NewReader(out))
	var docs []map[string]any
	for {
		var doc map[string]any
		err := dec.Decode(&doc)
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("decode YAML: %v\n%s", err, out)
		}
		docs = append(docs, doc)
	}
	if len(docs) != 4 {
		t.Fatalf("documents = %d, want 4: %v", len(docs), out)
	}
	wantKinds := []string{"ConfigMap", "Secret", "K8sWorkerProfile", "K8sWorkerPool"}
	for i, want := range wantKinds {
		if docs[i]["kind"] != want {
			t.Fatalf("doc %d kind = %v, want %s", i, docs[i]["kind"], want)
		}
	}
	if !strings.Contains(string(out), "timezone: Europe/Moscow") || !strings.Contains(string(out), "sssdConfigRef:") {
		t.Fatalf("profile lacks new fields:\n%s", out)
	}

	// Without --corp the references and secret manifests stay out, with a hint.
	noCorp := mustGenerate(t, Options{Provider: "vsphere", Template: "noble-template_1.1.0_k8s", HostRoot: tmp})
	if noCorp.Profile.Spec.CABundleRef != nil || noCorp.Profile.Spec.SSSDConfigRef != nil {
		t.Fatalf("refs emitted without --corp: %+v", noCorp.Profile.Spec)
	}
	if noCorp.Profile.Spec.Timezone != "Europe/Moscow" {
		t.Fatalf("timezone missing without --corp: %q", noCorp.Profile.Spec.Timezone)
	}
	foundHint := false
	for _, w := range noCorp.Warnings {
		if strings.Contains(w, "--corp") {
			foundHint = true
		}
	}
	if !foundHint {
		t.Fatalf("no --corp hint: %v", noCorp.Warnings)
	}
}
