# nodescale-crgen

Standalone Go tool that inspects an already-running worker node and prints a
multi-document YAML manifest with:

1. optional `<prefix>-ca-bundle` ConfigMap — corporate custom CA certificates
   (only with `--corp <prefix>` when custom CAs exist);
2. optional `<prefix>-sssd` Secret — `/etc/sssd/sssd.conf` (only with
   `--corp <prefix>` when the file exists);
3. `K8sWorkerProfile` — the OS/runtime declaration derived from the guest files;
4. `K8sWorkerPool` — the pool that adopts the existing workers.

Without `--corp`, only the profile and pool are emitted and a warning comment
tells the operator to rerun with `--corp` if custom CA/SSSD files were found on
the guest. The tool only reads the node's guest files (through `/host` inside a
`kubectl debug node/<worker>` pod). It does not talk to the Kubernetes API, does
not create/apply/patch anything, and stores no cluster objects. Applying the
printed YAML with `kubectl apply -f` remains a manual step.

## Build

```bash
make test build                 # bin/nodescale-crgen
make image TAG=0.2.0            # tags :0.2.0 and :latest
make image-push TAG=0.2.0
```

The image is `scratch` with a static binary, running as root only because it
reads `/host/etc/shadow`.

## Run on a worker

Run on the **highest-numbered worker** in the cluster (the `-wrk-NN` with the
largest `NN`). For example, if the cluster has workers `mycluster-wrk-01`
through `mycluster-wrk-05`, run the command on `mycluster-wrk-05`:

```bash
# --corp mycluster: optional prefix for generated corporate objects
#   (mycluster-ca-bundle ConfigMap + mycluster-sssd Secret).
#   Replace mycluster with your cluster/worker prefix, or omit --corp.
# --corp-namespace: namespace where those ConfigMap/Secret are created.
umask 077
kubectl debug -q --profile=general node/mycluster-wrk-05 -it \
  --image=registry.example.com/k8s-nodescale/nodescale-crgen:0.2.0 \
  -- /nodescale-crgen \
       --provider vcd \
       --template Ubuntu-24.04-ENG-Server \
       --corp mycluster \
       --corp-namespace nodescale-system \
  > nodescale-manifest.yaml
chmod 600 nodescale-manifest.yaml
```

`--corp mycluster` is optional and `mycluster` is only the prefix used for the
generated corporate objects: it emits ConfigMap `mycluster-ca-bundle`, Secret
`mycluster-sssd` and sets `spec.caBundleRef` / `spec.sssdConfigRef` to them in
`--corp-namespace` (`nodescale-system` by default). Use the same prefix as the
cluster/worker names: a cluster with workers `mycluster-wrk-01` ...
`mycluster-wrk-05` uses `--corp mycluster`. Replace `mycluster` with your own
prefix; omit `--corp` if you do not want the corporate ConfigMap/Secret
emitted (a warning will remind you if custom CA or SSSD files were found).

The highest-numbered worker is the right anchor for both pool-level values:

- **`replicas`** defaults to its `/etc/hostname` ordinal, so the pool adopts all
  existing workers up to that ordinal (holes are not counted).
- **`vmIPOffset`** is derived from its IP and ordinal:
  `offset(nodeIP in CIDR) - wNodeOffset - (ordinal - 1)`. Anchoring on the last
  worker makes new nodes continue after the last occupied address; if there are
  holes in the worker range, anchoring on a lower worker can make the next
  scaled-out worker collide with an existing one. Without holes the formula
  yields the same offset from any worker.

If you must run on another worker, pass `--replicas <highest ordinal>` and, when
the range has holes, `--vm-ip-offset` computed from the highest-numbered
worker's IP. The tool adds a warning comment to the manifest when `/etc/hosts`
lists a higher worker ordinal than the node it ran on.

Stdout is the complete multi-document YAML manifest and is redirected as a
whole to `nodescale-manifest.yaml`; that is intentional: with `--corp`, the
ConfigMap and Secret are written before the profile and pool, so a single
`kubectl apply -f nodescale-manifest.yaml` creates the referenced objects first.
Warnings are emitted at the end as YAML `#` comments (so `kubectl apply`
ignores them), and `-q` suppresses kubectl's own
`Creating debugging pod ...` informational line.

The file contains sensitive material when `--corp` is used: the SSSD Secret's
`stringData` includes the bind credentials, and the profile contains the OS
password hash and SSH key. Keep it owner-only (`umask 077` and `chmod 600`),
never commit it, and delete it after applying. If your process requires the
corporate objects in a separate file, split the generated documents by `kind`
before applying; otherwise apply the combined file after editing the placement
fields listed in the warning comments (they still hold `example.tfvars` values):

```bash
kubectl apply -f nodescale-manifest.yaml
```

Flags:

| Flag | Default | Meaning |
|---|---|---|
| `--provider` | required | `vcd` or `vsphere`; selects platform defaults and disk bus/unit conventions |
| `--template` | required | value written to `spec.flavor.template` |
| `--host-root` | `/host` | host filesystem root inside the debug pod |
| `--replicas` | worker ordinal | override `spec.replicas`; use when running on a worker that is not the highest ordinal |
| `--vm-ip-offset` | computed | override `spec.ipPlan.vmIPOffset` |
| `--corp` | empty | corporate manifest prefix (e.g. `mycluster`): emit `<prefix>-ca-bundle` ConfigMap and `<prefix>-sssd` Secret and set `caBundleRef`/`sssdConfigRef` in the profile |
| `--corp-namespace` | `nodescale-system` | namespace for the generated corporate ConfigMap/Secret and references |

The node debug pod mounts the host root at `/host` and shares the host kernel;
if `/host/proc` or `/host/sys` is not exposed by the bind mount, the tool reads
the debug container's `/proc` and `/sys` (same host kernel, and with the node
debug profile the same host PID namespace).

## What is derived

- **Identity**: `/etc/hostname` gives `namePrefix` (case preserved) by stripping
  `-wrk-<N>`; the ordinal gives default `replicas`. Pool metadata name is the
  lowercase prefix. CRs are cluster-scoped (no `metadata.namespace`).
- **Profile**: OS user/uid/gid/gecos and password hash (`/etc/passwd`,
  `/etc/shadow`), SSH key from cloud-init user-data `ssh_authorized_keys`
  (preserving its exact spacing for the hash; falls back to
  `/home/<user>/.ssh/authorized_keys`), SSH allowed sources from cloud-init
  user-data (falling back to sshd_config), NIC/DNS from netplan and
  `resolved.conf.d`, NTP from the chrony nodescale block, k8s/cri-tools/
  containerd versions from dpkg status, containerd sandbox and mirrors from
  `/etc/containerd` (including `certs.d`), apt mirror from `nodescale.sources`,
  k8s apt source from `kubernetes.list`, sysctls from
  `/etc/sysctl.d/99-zzz-nodescale.conf`, kernel modules from
  `/etc/modules-load.d/nodescale.conf`, timezone from `/etc/timezone`/
  `/etc/localtime`, sudoers groups from `/etc/sudoers.d`, access groups from
  `/etc/security/access.conf`, and chrony `server`/`pool` sources from
  `/etc/chrony/chrony.conf` + `sources.d`.
- **Corporate manifests (`--corp <prefix>`)**: extracts custom CA certs from
  `/usr/local/share/ca-certificates` into `<prefix>-ca-bundle` ConfigMap (key
  `ca-bundle.pem`) and `/etc/sssd/sssd.conf` into `<prefix>-sssd` Secret (key
  `sssd.conf`, in `--corp-namespace`, default `nodescale-system`), and emits
  them before the profile/pool documents with `caBundleRef`/`sssdConfigRef` set.
  Without `--corp` no refs are emitted and a warning tells the operator to
  rerun with the flag; the combined manifest can be applied with one
  `kubectl apply -f`.
- **Profile name and shape** follow the controller/Ansible templates:
  `<cluster lower>-os-k<k8s digits>-c<containerd digits>-<sha1(to_nice_json(spec))[:8]>`.
  The hash uses Python `json.dumps(spec, indent=4, sort_keys=True)` bytes;
  `kernelModules: []` and `sysctls: {}` are always present in the spec.
  The vCD shape includes `criToolsVersion` and omits `k8sAptSource`/
  `k8sAptKeyUrl`; the vSphere shape omits `criToolsVersion` and includes
  `k8sAptSource` and `k8sAptKeyUrl`.
- **Flavor**: `cpus` from `/proc/cpuinfo` (or cpu online), `memoryMB` =
  `ceil(MemTotalMiB / 1024) * 1024`, `osDiskGB` and data disk sizes from
  `/proc/1/mountinfo` + `/sys/class/block` for `/`, `/var`, `/var/lib`.
  vSphere sets `coresPerSocket = cpus / 2`; vCD ignores it.
  Disks use `paravirtual`, vCD bus `1` units `0/1`, vSphere bus `0` units `1/2`.
- **IP plan**: CIDR from netplan (address -> network prefix). `vmIPOffset` =
  `offset(nodeIP in CIDR) - wNodeOffset - (ordinal - 1)`, using the platform's
  default `wNodeOffset`; calculate it on the highest-numbered worker so the
  offset anchors after the last existing worker. Negative values are rejected
  with an error, and `--vm-ip-offset` overrides. `masterCount` is counted from
  `-mst-<N>` entries in `/etc/hosts`.
- **Join**: endpoint is the kubelet server host:port from
  `/etc/kubernetes/kubelet.conf`; labels include
  `node-role.kubernetes.io/worker: ""`. `join.tokenTTL`, `scaleDown`, `capacity`,
  `reconciliation`, `rollout`, `provisioning` are omitted to use controller/CRD
  defaults. `ingressPool` is emitted as `{}`.

### Platform defaults

| Field | vCD | vSphere |
|---|---|---|
| `dvmOffset` | `-3` | `2` |
| `ingressLB` | `3` | `0` (omitted) |
| `kubeapiLB` | `2` | `3` |
| `lbNodeOffset` | `0` (omitted) | `5` |
| `lbNodeCount` | `0` | `2` |
| `mNodeOffset` | `4` | `7` |
| `wNodeOffset` | `7` | `10` |
| `nodeCount` | `10` | `10` |

Placement fields are emitted with the values from the repository's
`example.tfvars` (`My-Org-Name`/`My-VDC-Name`/... for vCD and
`99AVNTG-KION`/`99_6248R-01-KION`/... for vSphere); the tool prints the exact
field list to edit before applying.

## Tests

`go test ./...` runs against guest-file fixtures under
`internal/crgen/testdata/vcd` and `testdata/vsphere`, checks the real vCD lab
hash vector `6d3d371c` (`kion-web-devx-os-k1359-c221-6d3d371c`), the vSphere
lab IP offset (`37`), YAML shape/determinism, and negative-offset/override
validation.
