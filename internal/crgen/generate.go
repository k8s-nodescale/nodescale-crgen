package crgen

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

const (
	APIVersion  = "k8s-nodescale.github.io/v1alpha1"
	KindProfile = "K8sWorkerProfile"
	KindPool    = "K8sWorkerPool"
)

type Options struct {
	Provider      string
	Template      string
	HostRoot      string
	Replicas      *int32
	VMIPOffset    *int
	CorpPrefix    string
	CorpNamespace string
}

type Manifest struct {
	Profile           ProfileObject
	Pool              PoolObject
	CABundleConfigMap *ConfigMapObject
	SSSDSecret        *SecretObject
	Platform          Platform
	Warnings          []string
	ProfileName       string
	WorkerOrdinal     int
	VMIPOffset        int
}

func Generate(opts Options) (*Manifest, error) {
	if strings.TrimSpace(opts.Provider) == "" {
		return nil, fmt.Errorf("--provider is required (vcd or vsphere)")
	}
	provider := strings.ToLower(strings.TrimSpace(opts.Provider))
	platform, ok := platformFor(provider)
	if !ok {
		return nil, fmt.Errorf("unsupported --provider %q (must be vcd or vsphere)", opts.Provider)
	}
	if strings.TrimSpace(opts.Template) == "" {
		return nil, fmt.Errorf("--template is required")
	}
	hostRoot := opts.HostRoot
	if hostRoot == "" {
		hostRoot = "/host"
	}
	h := NewHost(hostRoot)

	id, err := readIdentity(h)
	if err != nil {
		return nil, err
	}
	netInfo, warnings, err := discoverNetwork(h, id)
	if err != nil {
		return nil, err
	}
	cpus, err := ReadCPUs(h)
	if err != nil {
		return nil, err
	}
	memoryMB, err := ReadMemoryMB(h)
	if err != nil {
		return nil, err
	}
	osDiskGB, disks, diskWarnings, err := ReadDiskLayout(h, platform)
	if err != nil {
		return nil, err
	}
	warnings = append(warnings, diskWarnings...)
	endpoint, err := parseJoinEndpoint(h)
	if err != nil {
		return nil, err
	}
	profileSpec, profileWarnings, err := discoverProfile(h, netInfo, provider)
	if err != nil {
		return nil, err
	}
	warnings = append(warnings, profileWarnings...)

	corpPrefix := strings.TrimSpace(opts.CorpPrefix)
	corpNamespace := strings.TrimSpace(opts.CorpNamespace)
	if corpNamespace == "" {
		corpNamespace = "nodescale-system"
	}
	corpCABundle := discoverCorpCABundle(h)
	corpSSSDConfig := discoverSSSDConfig(h)
	var corpCM *ConfigMapObject
	var corpSecret *SecretObject
	if corpPrefix != "" {
		if corpCABundle != "" {
			cmName := corpPrefix + "-ca-bundle"
			corpCM = &ConfigMapObject{
				APIVersion: "v1",
				Kind:       "ConfigMap",
				Metadata:   Metadata{Name: cmName, Namespace: corpNamespace},
				Data:       map[string]string{"ca-bundle.pem": corpCABundle},
			}
			profileSpec.CABundleRef = &ConfigKeyRef{
				Kind: "ConfigMap", Name: cmName, Namespace: corpNamespace, Key: "ca-bundle.pem",
			}
		} else {
			warnings = append(warnings, "no custom CA certificates found under /usr/local/share/ca-certificates; caBundleRef not emitted")
		}
		if corpSSSDConfig != "" {
			secName := corpPrefix + "-sssd"
			corpSecret = &SecretObject{
				APIVersion: "v1",
				Kind:       "Secret",
				Metadata:   Metadata{Name: secName, Namespace: corpNamespace},
				Type:       "Opaque",
				StringData: map[string]string{"sssd.conf": corpSSSDConfig},
			}
			profileSpec.SSSDConfigRef = &ConfigKeyRef{
				Kind: "Secret", Name: secName, Namespace: corpNamespace, Key: "sssd.conf",
			}
		} else {
			warnings = append(warnings, "no /etc/sssd/sssd.conf found; sssdConfigRef not emitted")
		}
	} else {
		if corpCABundle != "" {
			warnings = append(warnings, "custom CA certificates found; pass --corp <prefix> to generate the ConfigMap and set caBundleRef")
		}
		if corpSSSDConfig != "" {
			warnings = append(warnings, "/etc/sssd/sssd.conf found; pass --corp <prefix> to generate the Secret and set sssdConfigRef")
		}
	}

	nodeOffset, err := offsetInCIDR(netInfo.CIDR, netInfo.NodeIP)
	if err != nil {
		return nil, err
	}
	var vmIPOffset int
	if opts.VMIPOffset != nil {
		if *opts.VMIPOffset < 0 {
			return nil, fmt.Errorf("--vm-ip-offset must be >= 0, got %d", *opts.VMIPOffset)
		}
		vmIPOffset = *opts.VMIPOffset
	} else {
		vmIPOffset = nodeOffset - platform.WNodeOffset - (id.Ordinal - 1)
		if vmIPOffset < 0 {
			return nil, fmt.Errorf("computed vmIPOffset is negative (%d): node IP %s is at offset %d in %s, wNodeOffset is %d and worker ordinal is %d; check --provider/--template inputs or pass --vm-ip-offset explicitly",
				vmIPOffset, netInfo.NodeIP.String(), nodeOffset, netInfo.CIDR.String(), platform.WNodeOffset, id.Ordinal)
		}
	}

	replicas := int32(id.Ordinal)
	if opts.Replicas != nil {
		if *opts.Replicas < 0 {
			return nil, fmt.Errorf("--replicas must be >= 0, got %d", *opts.Replicas)
		}
		replicas = *opts.Replicas
	}

	profileName, err := ProfileName(id.NamePrefix, profileSpec)
	if err != nil {
		return nil, err
	}
	profile := ProfileObject{
		APIVersion: APIVersion,
		Kind:       KindProfile,
		Metadata:   Metadata{Name: profileName},
		Spec:       profileSpec,
	}

	flavor := FlavorSpec{
		CPUs:     cpus,
		MemoryMB: memoryMB,
		OSDiskGB: osDiskGB,
		Template: opts.Template,
		Disks:    disks,
	}
	if provider == "vsphere" && cpus >= 2 {
		flavor.CoresPerSocket = cpus / 2
	}
	ipPlan := IPPlanSpec{
		CIDR:         netInfo.CIDR.String(),
		Gateway:      netInfo.Gateway,
		VMIPOffset:   vmIPOffset,
		DVMOffset:    platform.DVMOffset,
		MNodeOffset:  platform.MNodeOffset,
		WNodeOffset:  platform.WNodeOffset,
		KubeAPILB:    platform.KubeAPILB,
		IngressLB:    platform.IngressLB,
		LBNodeOffset: platform.LBNodeOffset,
		LBNodeCount:  platform.LBNodeCount,
		MasterCount:  netInfo.MasterCount,
		NodeCount:    platform.NodeCount,
	}
	poolSpec := PoolSpec{
		Replicas:   replicas,
		NamePrefix: id.NamePrefix,
		Provider:   provider,
		ProfileRef: profileName,
		Flavor:     flavor,
		IPPlan:     ipPlan,
		Join: JoinSpec{
			Endpoint: endpoint,
			Labels: map[string]string{
				"node-role.kubernetes.io/worker": "",
			},
		},
		IngressPool: map[string]any{},
	}
	pool := PoolObject{
		APIVersion: APIVersion,
		Kind:       KindPool,
		Metadata:   Metadata{Name: strings.ToLower(id.NamePrefix)},
		Spec:       poolSpec,
	}

	return &Manifest{
		Profile:           profile,
		Pool:              pool,
		CABundleConfigMap: corpCM,
		SSSDSecret:        corpSecret,
		Platform:          platform,
		Warnings:          warnings,
		ProfileName:       profileName,
		WorkerOrdinal:     id.Ordinal,
		VMIPOffset:        vmIPOffset,
	}, nil
}

func offsetInCIDR(cidr *net.IPNet, ip net.IP) (int, error) {
	if cidr == nil {
		return 0, fmt.Errorf("no CIDR available")
	}
	base := cidr.IP.To4()
	addr := ip.To4()
	if base == nil || addr == nil {
		return 0, fmt.Errorf("only IPv4 addressing is supported (CIDR %s, IP %s)", cidr.String(), ip.String())
	}
	b := binary.BigEndian.Uint32(base)
	a := binary.BigEndian.Uint32(addr)
	if a < b {
		return 0, fmt.Errorf("node IP %s is outside CIDR %s", ip.String(), cidr.String())
	}
	diff := int(a - b)
	ones, bits := cidr.Mask.Size()
	if bits == 32 && ones >= 0 && diff >= (1<<(32-ones)) {
		return 0, fmt.Errorf("node IP %s is outside CIDR %s", ip.String(), cidr.String())
	}
	return diff, nil
}

func marshalYAMLIndent2(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(v); err != nil {
		_ = enc.Close()
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// RenderYAML returns the manifest documents: optional corporate ConfigMap and
// Secret first (so kubectl apply creates them before the profile references
// them), then profile, then pool.
func (m *Manifest) RenderYAML() ([]byte, error) {
	var buf bytes.Buffer
	writeDoc := func(v any) error {
		raw, err := marshalYAMLIndent2(v)
		if err != nil {
			return err
		}
		buf.Write(raw)
		if !bytes.HasSuffix(raw, []byte("\n")) {
			buf.WriteByte('\n')
		}
		buf.WriteString("---\n")
		return nil
	}
	if m.CABundleConfigMap != nil {
		if err := writeDoc(m.CABundleConfigMap); err != nil {
			return nil, fmt.Errorf("marshal ca bundle configmap: %w", err)
		}
	}
	if m.SSSDSecret != nil {
		if err := writeDoc(m.SSSDSecret); err != nil {
			return nil, fmt.Errorf("marshal sssd secret: %w", err)
		}
	}
	if err := writeDoc(&m.Profile); err != nil {
		return nil, fmt.Errorf("marshal profile: %w", err)
	}
	poolYAML, err := marshalYAMLIndent2(&m.Pool)
	if err != nil {
		return nil, fmt.Errorf("marshal pool: %w", err)
	}
	poolYAML = injectPlacementComments(poolYAML, m.Platform)
	buf.Write(poolYAML)
	if !bytes.HasSuffix(poolYAML, []byte("\n")) {
		buf.WriteByte('\n')
	}
	// kubectl debug forwards the pod's stdout and stderr into its own stdout, so
	// warnings are emitted as YAML comments at the end: the file stays valid
	// YAML for kubectl apply while still showing everything to review.
	buf.WriteString(m.FormatWarnings())
	return buf.Bytes(), nil
}

// injectPlacementComments inserts the provider placement block as commented-out
// EXAMPLE ONLY fields. The values are intentionally not active so the manifest
// cannot silently adopt example tfvars placement data; the operator uncomments
// and replaces them with the real environment values.
func injectPlacementComments(poolYAML []byte, platform Platform) []byte {
	lines := []string{"  " + platform.Name + ":"}
	for _, f := range platform.WarnFields {
		key := f.Path
		if i := strings.LastIndexByte(key, '.'); i >= 0 {
			key = key[i+1:]
		}
		example := f.Example
		if strings.ContainsAny(example, " \t") {
			example = strconv.Quote(example)
		}
		comment := "  # EXAMPLE ONLY"
		if f.Comment != "" {
			comment += ": " + f.Comment
		}
		lines = append(lines, fmt.Sprintf("    %s: #%s%s", key, example, comment))
	}
	block := strings.Join(lines, "\n") + "\n"
	yaml := string(poolYAML)
	const marker = "\n  ipPlan:\n"
	i := strings.Index(yaml, marker)
	if i < 0 {
		return poolYAML
	}
	return []byte(yaml[:i+1] + block + yaml[i+1:])
}

// FormatWarnings renders the warnings as YAML comments, listing derived issues
// and the platform placement fields that still carry example.tfvars values.
func (m *Manifest) FormatWarnings() string {
	var raw strings.Builder
	for _, w := range m.Warnings {
		fmt.Fprintf(&raw, "warning: %s\n", w)
	}
	fmt.Fprintf(&raw, "WARNING: edit these %s placement fields before kubectl apply (the commented EXAMPLE ONLY values in the manifest):\n", m.Platform.Name)
	for _, f := range m.Platform.WarnFields {
		fmt.Fprintf(&raw, "  - %s (example: %s)\n", f.Path, f.Example)
	}
	if m.Platform.Name == "vsphere" {
		fmt.Fprintf(&raw, "  - NOTE: spec.vsphere.host is OPTIONAL: leave it empty/omit to let vCenter choose any host in spec.vsphere.cluster; set it only to pin new workers to one ESXi host (this also narrows capacity pre-flight to that host; existing workers are not moved)\n")
	}
	fmt.Fprintf(&raw, "  - spec.flavor.template is %q from --template; verify it matches this cluster's template\n", m.Pool.Spec.Flavor.Template)
	var b strings.Builder
	for _, line := range strings.Split(strings.TrimSuffix(raw.String(), "\n"), "\n") {
		fmt.Fprintf(&b, "# %s\n", line)
	}
	return b.String()
}
