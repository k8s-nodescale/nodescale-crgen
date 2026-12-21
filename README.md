# nodescale-crgen

## Description

`nodescale-crgen` is a standalone Go tool that inspects an already-running
worker node and prints a multi-document YAML manifest. It runs inside a
`kubectl debug node/<worker>` pod, reads the guest filesystem through `/host`,
and does not talk to the Kubernetes API, create objects, or modify the cluster.
Applying the generated YAML remains a manual step.

The output can contain up to four documents, in this order:

1. optional `<prefix>-ca-bundle` ConfigMap — corporate custom CA certificates
   (only with `--corp <prefix>`, when custom CAs exist on the guest);
2. optional `<prefix>-sssd` Secret — `/etc/sssd/sssd.conf` (only with
   `--corp <prefix>`, when the file exists);
3. `K8sWorkerProfile` — the OS/runtime declaration derived from the guest;
4. `K8sWorkerPool` — the pool that adopts the existing workers; its
   `spec.ipPlan.gateway` is derived from the default route in the selected
   netplan interface.

`--corp <prefix>` controls the corporate objects: for example `--corp mycluster`
emits `mycluster-ca-bundle` and `mycluster-sssd` and points the profile at them
in `--corp-namespace` (default `nodescale-system`). Without `--corp`, only the
profile and pool are emitted, with a warning comment if custom CA/SSSD files
were found. Warnings at the end of the stream are YAML `#` comments.

## How to Use

Run from a machine with `kubectl` access to the cluster. The examples use the
generic cluster prefix `mycluster` and the combined output file
`NODESCALE_all.yaml`; replace `mycluster` with your own cluster/worker prefix.
`--corp mycluster` is optional — omit `--corp` if you do not want the corporate
ConfigMap/Secret emitted. The output can contain sensitive values, so write it
owner-only (`umask 077`, `chmod 600`).

Run the tool on the **highest-numbered worker** (the `-wrk-NN` with the largest
`NN`): `spec.replicas` and `spec.ipPlan.vmIPOffset` are anchored after that
worker so newly created nodes continue after the last occupied address. Negative
computed offsets and negative `--vm-ip-offset` overrides are rejected. The
placement fields in `K8sWorkerPool` still carry example tfvars values and must
be edited before applying.

<details>
<summary><b>Option 1 — Public environment (Docker Hub image)</b></summary>

```bash
# --corp mycluster: optional prefix for generated corporate objects
#   (mycluster-ca-bundle ConfigMap + mycluster-sssd Secret).
#   Replace mycluster with your cluster/worker prefix, or omit --corp.
# --corp-namespace: namespace where those ConfigMap/Secret are created.
umask 077
kubectl debug -q --profile=general node/mycluster-wrk-05 -it \
  --image=docker.io/werton13/nodescale-crgen:0.2.7 \
  -- /nodescale-crgen \
       --provider vcd \
       --template Ubuntu-24.04-ENG-Server \
       --corp mycluster \
       --corp-namespace nodescale-system \
  > NODESCALE_all.yaml
chmod 600 NODESCALE_all.yaml
```

For vSphere, use `--provider vsphere` and set `--template` to the vSphere VM
template name or inventory path.

> [!CAUTION]
> **Review and update the generated manifest before applying it.** The tool
> derives values from the guest and from example tfvars; they will not match a
> different environment. Check and update at least:
>
> - `spec.vcd.*` (`org`, `vdc`, `vapp`, `orgNetwork`, `catalog`, `catalogOrg`)
>   for vCD, or `spec.vsphere.*` (`datacenter`, `cluster`, `datastore`,
>   `folder`, `network`, optional `resourcePool`, optional `host` pin) for
>   vSphere. The generated placement block shows keys with example values in
>   comments (`field: #example  # EXAMPLE ONLY: ...`): replace them with real
>   values.
> - `spec.vsphere.host` is **optional**: leave it empty or omit it to let
>   vCenter choose any host in `spec.vsphere.cluster`; set it only to pin new
>   workers to one ESXi host (this also narrows capacity pre-flight to that
>   host; existing workers are not moved).
> - `spec.flavor.template` — must match the cluster's actual VM template or
>   inventory path (from `--template`); also review `cpus`, `memoryMB`,
>   `osDiskGB`, `coresPerSocket` and `disks[]` if your cluster differs.
> - `spec.ipPlan.*` — `cidr`, `gateway` (derived from the netplan default
>   route; verify it matches the real gateway, and set it manually if a warning
>   says it could not be detected), `vmIPOffset`, `wNodeOffset`, `mNodeOffset`,
>   `kubeapiLB`, `nodeCount`, and `reserved[]`.
> - `spec.join.endpoint` and `spec.join.labels` — verify the API endpoint and
>   node labels match the target cluster.
> - Profile values — `osUser`, UID/GID/GECOS, password hash, SSH key/allow
>   sources, `nicName` (resolved from netplan match patterns when the map key
>   is a logical ID such as `nics`), DNS, versions, `k8sAptKeyUrl` (derived
>   from `k8sAptSource` when present), mirrors, sysctls, kernel modules, `caBundleRef` and
>   `sssdConfigRef`; verify the generated profile matches the guest and the
>   corporate prefix/namespace. Every local login account with a usable
>   password hash or SSH key is discovered; the baseline image account
>   `local` is skipped. One remaining account uses the legacy `osUser` fields;
>   multiple accounts also emit `users` with each account's UID/GID and
>   credentials (requires a controller/CRD version that supports `users`).
> - `spec.capacity`, `spec.scaleDown`, `spec.reconciliation`, `spec.rollout`
>   and `spec.profileReconcile` — omitted to use controller/CRD defaults; add
>   cluster-specific values such as `capacity.cpuPerCore` when needed.
> - The `#` warning comments at the bottom of the file, which list the exact
>   example fields still requiring replacement.
> - Sensitive content: the corporate Secret contains SSSD bind credentials,
>   and the profile contains the OS password hash and SSH key. Keep the file
>   `chmod 600`, never commit it, and delete it after applying.

After review, apply the file (corporate objects come before the profile/pool):

```bash
kubectl apply -f NODESCALE_all.yaml
```

</details>

<details>
<summary><b>Option 2 — Private environment (internal registry image)</b></summary>

Use the private registry image in place of the public Docker Hub image. The
abstract registry URL `registry.example.com` below stands for your private
registry FQDN; replace it with the actual private registry host before running:

```bash
# Replace registry.example.com with the private registry FQDN.
# --corp mycluster: optional prefix for generated corporate objects
#   (mycluster-ca-bundle ConfigMap + mycluster-sssd Secret).
umask 077
kubectl debug -q --profile=general node/mycluster-wrk-05 -it \
  --image=registry.example.com/k8s-nodescale/nodescale-crgen:0.2.7 \
  -- /nodescale-crgen \
       --provider vcd \
       --template Ubuntu-24.04-ENG-Server \
       --corp mycluster \
       --corp-namespace nodescale-system \
  > NODESCALE_all.yaml
chmod 600 NODESCALE_all.yaml
```

For vSphere, use `--provider vsphere` and set `--template` to the vSphere VM
template name or inventory path.

> [!CAUTION]
> **Review and update the generated manifest before applying it.** The tool
> derives values from the guest and from example tfvars; they will not match a
> different environment. Check and update at least:
>
> - `spec.vcd.*` (`org`, `vdc`, `vapp`, `orgNetwork`, `catalog`, `catalogOrg`)
>   for vCD, or `spec.vsphere.*` (`datacenter`, `cluster`, `datastore`,
>   `folder`, `network`, optional `resourcePool`, optional `host` pin) for
>   vSphere. The generated placement block shows keys with example values in
>   comments (`field: #example  # EXAMPLE ONLY: ...`): replace them with real
>   values.
> - `spec.vsphere.host` is **optional**: leave it empty or omit it to let
>   vCenter choose any host in `spec.vsphere.cluster`; set it only to pin new
>   workers to one ESXi host (this also narrows capacity pre-flight to that
>   host; existing workers are not moved).
> - `spec.flavor.template` — must match the cluster's actual VM template or
>   inventory path (from `--template`); also review `cpus`, `memoryMB`,
>   `osDiskGB`, `coresPerSocket` and `disks[]` if your cluster differs.
> - `spec.ipPlan.*` — `cidr`, `gateway` (derived from the netplan default
>   route; verify it matches the real gateway, and set it manually if a warning
>   says it could not be detected), `vmIPOffset`, `wNodeOffset`, `mNodeOffset`,
>   `kubeapiLB`, `nodeCount`, and `reserved[]`.
> - `spec.join.endpoint` and `spec.join.labels` — verify the API endpoint and
>   node labels match the target cluster.
> - Profile values — `osUser`, UID/GID/GECOS, password hash, SSH key/allow
>   sources, `nicName` (resolved from netplan match patterns when the map key
>   is a logical ID such as `nics`), DNS, versions, mirrors, sysctls, kernel modules, `caBundleRef` and
>   `sssdConfigRef`; verify the generated profile matches the guest and the
>   corporate prefix/namespace.
> - `spec.capacity`, `spec.scaleDown`, `spec.reconciliation`, `spec.rollout`
>   and `spec.profileReconcile` — omitted to use controller/CRD defaults; add
>   cluster-specific values such as `capacity.cpuPerCore` when needed.
> - The `#` warning comments at the bottom of the file, which list the exact
>   example fields still requiring replacement.
> - Sensitive content: the corporate Secret contains SSSD bind credentials,
>   and the profile contains the OS password hash and SSH key. Keep the file
>   `chmod 600`, never commit it, and delete it after applying.

After review, apply the file (corporate objects come before the profile/pool):

```bash
kubectl apply -f NODESCALE_all.yaml
```

</details>

<details>
<summary><b>Flags</b></summary>

| Flag | Default | Meaning |
|---|---|---|
| `--provider` | required | `vcd` or `vsphere`; selects platform defaults and disk bus/unit conventions |
| `--template` | required | value written to `spec.flavor.template` |
| `--host-root` | `/host` | host filesystem root inside the debug pod |
| `--replicas` | worker ordinal | override `spec.replicas`; use when running on a worker that is not the highest ordinal |
| `--vm-ip-offset` | computed | override `spec.ipPlan.vmIPOffset` |
| `--corp` | empty | corporate manifest prefix (e.g. `mycluster`): emit `<prefix>-ca-bundle` ConfigMap and `<prefix>-sssd` Secret and set `caBundleRef`/`sssdConfigRef` in the profile |
| `--corp-namespace` | `nodescale-system` | namespace for the generated corporate ConfigMap/Secret and references |

</details>

<details>
<summary><b>Optional helpers</b></summary>

### Split a combined manifest into corporate and CR files

`nodescale-crgen` writes all documents to one YAML stream. To make manual review
easier, split `NODESCALE_all.yaml` with mikefarah `yq` v4 into files with the
`NODESCALE_` prefix:

- `NODESCALE_corp.yaml` — ConfigMap and Secret (corporate CA/SSSD artifacts)
- `NODESCALE_crs.yaml` — `K8sWorkerProfile` and `K8sWorkerPool` (CRs), including
  the trailing warning comments

```bash
umask 077
yq eval 'select(.kind == "ConfigMap" or .kind == "Secret")' \
  NODESCALE_all.yaml > NODESCALE_corp.yaml
yq eval 'select(.kind == "K8sWorkerProfile" or .kind == "K8sWorkerPool")' \
  NODESCALE_all.yaml > NODESCALE_crs.yaml
chmod 600 NODESCALE_corp.yaml NODESCALE_crs.yaml
```

> [!CAUTION]
> **Apply the corporate file first when it is non-empty, then the CR manifest
> after editing its placement fields:**

```bash
[ -s NODESCALE_corp.yaml ] && kubectl apply -f NODESCALE_corp.yaml
kubectl apply -f NODESCALE_crs.yaml
```

Both files remain sensitive (`NODESCALE_corp.yaml` contains the SSSD Secret and
`NODESCALE_crs.yaml` contains the profile password hash/SSH key); keep them
owner-only and do not commit them.

</details>
