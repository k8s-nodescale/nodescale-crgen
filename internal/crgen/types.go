package crgen

// ProfileSpec mirrors the K8sWorkerProfile spec (api/v1alpha1 BootstrapConfig).
// Field order follows the Ansible profile template; the canonical JSON used for
// the name hash sorts keys independently.
type ProfileSpec struct {
	OSUser            string   `yaml:"osUser"`
	OSUserUID         int32    `yaml:"osUserUid,omitempty"`
	OSUserGID         int32    `yaml:"osUserGid,omitempty"`
	OSUserGecos       string   `yaml:"osUserGecos,omitempty"`
	OSPasswordHash    string   `yaml:"osPasswordHash"`
	SSHAuthorizedKey  string   `yaml:"sshAuthorizedKey"`
	SSHAllowedSources []string `yaml:"sshAllowedSources,omitempty"`
	// Users carries every local login account the worker must have. It is
	// emitted only when more than one account qualifies, so a single-account
	// profile keeps the legacy osUser fields and the profile name hash it
	// already had. The legacy fields always describe the primary account,
	// which is Users[0] when this list is present.
	Users           []LocalUserSpec   `yaml:"users,omitempty"`
	NICName         string            `yaml:"nicName"`
	DNS             []string          `yaml:"dns,omitempty"`
	NTPServers      []string          `yaml:"ntpServers,omitempty"`
	Timezone        string            `yaml:"timezone,omitempty"`
	SSSDConfigRef   *ConfigKeyRef     `yaml:"sssdConfigRef,omitempty"`
	SudoersGroups   []string          `yaml:"sudoersGroups,omitempty"`
	AccessGroups    []string          `yaml:"accessGroups,omitempty"`
	CABundleRef     *ConfigKeyRef     `yaml:"caBundleRef,omitempty"`
	K8sVersion      string            `yaml:"k8sVersion"`
	K8sMinorRepo    string            `yaml:"k8sMinorRepo"`
	CriToolsVersion string            `yaml:"criToolsVersion,omitempty"`
	K8sAptSource    string            `yaml:"k8sAptSource,omitempty"`
	K8sAptKeyURL    string            `yaml:"k8sAptKeyUrl,omitempty"`
	Containerd      *ContainerdSpec   `yaml:"containerd,omitempty"`
	Apt             *AptSpec          `yaml:"apt,omitempty"`
	Sysctls         map[string]string `yaml:"sysctls"`
	KernelModules   []string          `yaml:"kernelModules"`
}

// LocalUserSpec is one local login account carried by a profile. UID and GID
// are pinned so a controller-built worker creates the account with the same
// numeric ids as the worker the profile was discovered from, regardless of the
// order cloud-init creates accounts in.
type LocalUserSpec struct {
	Name              string   `yaml:"name"`
	UID               int32    `yaml:"uid,omitempty"`
	GID               int32    `yaml:"gid,omitempty"`
	Gecos             string   `yaml:"gecos,omitempty"`
	Shell             string   `yaml:"shell,omitempty"`
	PasswordHash      string   `yaml:"passwordHash,omitempty"`
	SSHAuthorizedKeys []string `yaml:"sshAuthorizedKeys,omitempty"`
}

type ConfigKeyRef struct {
	Kind      string `yaml:"kind,omitempty"`
	Name      string `yaml:"name"`
	Namespace string `yaml:"namespace,omitempty"`
	Key       string `yaml:"key"`
}

type ConfigMapObject struct {
	APIVersion string            `yaml:"apiVersion"`
	Kind       string            `yaml:"kind"`
	Metadata   Metadata          `yaml:"metadata"`
	Data       map[string]string `yaml:"data"`
}

type SecretObject struct {
	APIVersion string            `yaml:"apiVersion"`
	Kind       string            `yaml:"kind"`
	Metadata   Metadata          `yaml:"metadata"`
	Type       string            `yaml:"type,omitempty"`
	StringData map[string]string `yaml:"stringData,omitempty"`
	Data       map[string]string `yaml:"data,omitempty"`
}

type ContainerdSpec struct {
	Version            string              `yaml:"version"`
	SandboxImage       string              `yaml:"sandboxImage"`
	InsecureSkipVerify bool                `yaml:"insecureSkipVerify,omitempty"`
	Mirrors            map[string][]string `yaml:"mirrors,omitempty"`
}

type AptSpec struct {
	Mirror string `yaml:"mirror"`
}

type Metadata struct {
	Name      string `yaml:"name"`
	Namespace string `yaml:"namespace,omitempty"`
}

type ProfileObject struct {
	APIVersion string      `yaml:"apiVersion"`
	Kind       string      `yaml:"kind"`
	Metadata   Metadata    `yaml:"metadata"`
	Spec       ProfileSpec `yaml:"spec"`
}

type DiskSpec struct {
	SizeGB     int32  `yaml:"sizeGB"`
	Mount      string `yaml:"mount,omitempty"`
	BusType    string `yaml:"busType,omitempty"`
	BusNumber  int32  `yaml:"busNumber"`
	UnitNumber int32  `yaml:"unitNumber"`
}

type FlavorSpec struct {
	CPUs           int32      `yaml:"cpus"`
	CoresPerSocket int32      `yaml:"coresPerSocket,omitempty"`
	MemoryMB       int32      `yaml:"memoryMB"`
	OSDiskGB       int32      `yaml:"osDiskGB"`
	Template       string     `yaml:"template"`
	Disks          []DiskSpec `yaml:"disks,omitempty"`
}

type VCDSpec struct {
	Org        string `yaml:"org"`
	VDC        string `yaml:"vdc"`
	VApp       string `yaml:"vapp"`
	OrgNetwork string `yaml:"orgNetwork"`
	Catalog    string `yaml:"catalog,omitempty"`
	CatalogOrg string `yaml:"catalogOrg,omitempty"`
}

type VSphereSpec struct {
	Datacenter string `yaml:"datacenter"`
	Cluster    string `yaml:"cluster"`
	Datastore  string `yaml:"datastore"`
	Folder     string `yaml:"folder"`
	Network    string `yaml:"network"`
	Host       string `yaml:"host,omitempty"`
}

type IPPlanSpec struct {
	CIDR         string   `yaml:"cidr"`
	Gateway      string   `yaml:"gateway,omitempty"`
	VMIPOffset   int      `yaml:"vmIPOffset"`
	DVMOffset    int      `yaml:"dvmOffset"`
	MNodeOffset  int      `yaml:"mNodeOffset"`
	WNodeOffset  int      `yaml:"wNodeOffset"`
	KubeAPILB    int      `yaml:"kubeapiLB"`
	IngressLB    int      `yaml:"ingressLB,omitempty"`
	LBNodeOffset int      `yaml:"lbNodeOffset,omitempty"`
	LBNodeCount  int32    `yaml:"lbNodeCount"`
	MasterCount  int32    `yaml:"masterCount"`
	NodeCount    int32    `yaml:"nodeCount"`
	Reserved     []string `yaml:"reserved,omitempty"`
}

type JoinSpec struct {
	Endpoint string            `yaml:"endpoint"`
	Labels   map[string]string `yaml:"labels"`
}

type PoolSpec struct {
	Replicas    int32          `yaml:"replicas"`
	NamePrefix  string         `yaml:"namePrefix"`
	Provider    string         `yaml:"provider"`
	ProfileRef  string         `yaml:"profileRef"`
	Flavor      FlavorSpec     `yaml:"flavor"`
	VCD         *VCDSpec       `yaml:"vcd,omitempty"`
	VSphere     *VSphereSpec   `yaml:"vsphere,omitempty"`
	IPPlan      IPPlanSpec     `yaml:"ipPlan"`
	Join        JoinSpec       `yaml:"join"`
	IngressPool map[string]any `yaml:"ingressPool"`
}

type PoolObject struct {
	APIVersion string   `yaml:"apiVersion"`
	Kind       string   `yaml:"kind"`
	Metadata   Metadata `yaml:"metadata"`
	Spec       PoolSpec `yaml:"spec"`
}

// Platform contains the provider defaults copied from the Terraform variables
// and example.tfvars pairs.
type Platform struct {
	Name         string
	DVMOffset    int
	IngressLB    int
	LBNodeOffset int
	LBNodeCount  int32
	KubeAPILB    int
	MNodeOffset  int
	WNodeOffset  int
	NodeCount    int32
	DiskBus      int32
	DiskUnit     map[string]int32
	WarnFields   []WarnField
}

type WarnField struct {
	Path    string
	Example string
	Comment string
}

func platformFor(provider string) (Platform, bool) {
	switch provider {
	case "vcd":
		return Platform{
			Name:         "vcd",
			DVMOffset:    -3,
			IngressLB:    3,
			LBNodeOffset: 0,
			LBNodeCount:  0,
			KubeAPILB:    2,
			MNodeOffset:  4,
			WNodeOffset:  7,
			NodeCount:    10,
			DiskBus:      1,
			DiskUnit: map[string]int32{
				"/var":     0,
				"/var/lib": 1,
			},
			WarnFields: []WarnField{
				{"spec.vcd.org", "My-Org-Name", "replace with the real vCD organization"},
				{"spec.vcd.vdc", "My-VDC-Name", "replace with the real vCD virtual data center"},
				{"spec.vcd.vapp", "mts-k8s-lab", "replace with the real vCD vApp"},
				{"spec.vcd.orgNetwork", "routed-k8s-net", "replace with the real vCD org network"},
				{"spec.vcd.catalog", "Templates", "replace with the real vCD catalog"},
			},
		}, true
	case "vsphere":
		return Platform{
			Name:         "vsphere",
			DVMOffset:    2,
			IngressLB:    0,
			LBNodeOffset: 5,
			LBNodeCount:  2,
			KubeAPILB:    3,
			MNodeOffset:  7,
			WNodeOffset:  10,
			NodeCount:    10,
			DiskBus:      0,
			DiskUnit: map[string]int32{
				"/var":     1,
				"/var/lib": 2,
			},
			WarnFields: []WarnField{
				{"spec.vsphere.datacenter", "99AVNTG-KION", "replace with the real vCenter datacenter name"},
				{"spec.vsphere.cluster", "99_6248R-01-KION", "replace with the real vSphere compute cluster"},
				{"spec.vsphere.datastore", "99DOR01-KION_6248R-01-KION_SSD_16TB_L05", "replace with the real vSphere datastore"},
				{"spec.vsphere.folder", "/K8S Infrastructure/K8s-WEB-STAGE-AVNTG", "replace with the real vSphere VM folder path"},
				{"spec.vsphere.network", "S_K8s_WEB", "replace with the real vSphere port group"},
				{"spec.vsphere.host", "99sl201-kion-04.mtscloud.local", "OPTIONAL ESXi host pin; leave empty/omit to let vCenter choose any host in the cluster; setting it pins new workers and narrows capacity pre-flight to this host (existing workers are not moved)"},
			},
		}, true
	default:
		return Platform{}, false
	}
}
