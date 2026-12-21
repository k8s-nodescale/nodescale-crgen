# nodescale-crgen roadmap

## OS-profile parity with Terraform + Ansible workers

The controller profile (`K8sWorkerProfile.spec`, `BootstrapConfig`) gained fields
that `nodescale-crgen` must derive or explicitly warn about when generating a
profile from a running worker. Controller release **1.5.0** adds:
`timezone`, `sssdConfigRef`, `sudoersGroups`, `accessGroups`; the controller
also now renders `/etc/crictl.yaml` and holds `cri-tools`.

### Planned crgen changes

- [x] **`timezone`** — derive from guest `/etc/timezone` or
  `/etc/localtime` symlink (e.g. `Europe/Moscow`) and emit
  `spec.timezone`; include it in the profile canonical JSON/hash when set.
- [x] **`sudoersGroups`** — parse `/etc/sudoers.d/*` for group sudo rules
  (`%GROUP ALL=(ALL:ALL) NOPASSWD: ALL`), normalise names, exclude operator
  user rules and emit `spec.sudoersGroups`.
- [x] **`accessGroups`** — parse `/etc/security/access.conf` for
  `+:<principal>:ALL` entries, exclude the operator account (already covered by
  `osUser`) and root local-only entries, and emit `spec.accessGroups`
  (preserve names with spaces, e.g. `0000 G Unix Admin`).
- [x] **`sssdConfigRef`** — detect `/etc/sssd/sssd.conf` and `/etc/nsswitch.conf`
  `sss` usage. The profile must not inline secret `sssd.conf`/bind credentials:
  warn that a Secret/ConfigMap must be created and emit a placeholder ref or
  generated `kubectl create secret` instructions. Include the field in the
  profile shape when configured.
- [x] **Full CA bundle / `caBundleRef`** — detect custom
  `/usr/local/share/ca-certificates/*.crt` and emit/point to the baseline CA
  bundle (or warn when `caBundleRef` is not set), including
  `MTS Class 2 Root CA G2` needed by Nexus.
- [x] **NTP / chrony** — emit `ntpServers` only when chrony configuration is
  actually present; warn if the guest has no chrony package or config.
- [ ] **Canonical profile hash / name** — add `timezone`, `sssdConfigRef`,
  `sudoersGroups`, `accessGroups` to the canonical spec when set, keep existing
  name vectors stable for profiles without the new fields, and add tests for
  both shapes.
- [x] **Account derivation** — never pick a stale `local` account over the
  canonical admin (`kuberadm`): derive uid/gid/gecos/password hash and SSH key
  from the real cluster declaration; keep warning when the shadow hash is
  locked (`!`).
- [ ] **Controller-side items documented** — `/etc/crictl.yaml` and
  `apt-mark hold cri-tools` are controller template/runtime behavior, not
  profile fields; crgen does not emit them but should reflect them in parity
  documentation/tests when comparing a worker.
- [ ] **CPU topology / `coresPerSocket`** — stop guessing
  `coresPerSocket = cpus / 2` in vSphere mode. Read the real guest topology
  from `/sys/devices/system/cpu/cpu*/topology/physical_package_id` and `core_id`
  (or `physical id` / `core id` in `/proc/cpuinfo`), count `sockets = unique
  physical_package_id`, and emit `coresPerSocket = CPUs / sockets` (e.g. 8 vCPU
  across 4 sockets = 2, not 4). If topology cannot be read reliably, emit `0` /
  omit `coresPerSocket` instead of guessing. Add unit tests with sysfs/proc
  fixtures.
