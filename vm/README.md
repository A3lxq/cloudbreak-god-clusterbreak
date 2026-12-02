# VM / OVA -- Clusterbreak (God tier, final capstone)

Guest OS: **Ubuntu Server 24.04 LTS** (official cloud image), via
QEMU/KVM + cloud-init (NoCloud). **Kubernetes-in-VM** -- this box's
whole point is a real Kubernetes RBAC privilege-escalation chain,
which has no Docker-backend equivalent at all. This VM runs a real,
single-node [k3s](https://k3s.io/) cluster inside the guest as the
deliberately-vulnerable target, installed by `remote-provision.sh`
(not cloud-init -- it needs to run after Docker is up, since the
app image is built with `docker build` and imported straight into
k3s's own containerd store, no registry involved at all). Docker is
this box's IMAGE-BUILD tool only; k3s's own containerd is what
actually runs the pod. Same pattern already proven for
`cloudbreak-expert-k8sedge`.

Unlike k8sedge, this box's own exploit primitive is a plain HTTP
POST -- a PyYAML `!!python/object/apply:` deserialization gadget --
so `verify.sh` drives the entire chain remotely over the published
port with nothing to compile on the guest, and the guest needs no
JDK at all.

## Design notes

- **Everything runs in the `default` namespace.** The real orchestrator
  (`ctf-orchestrator/orchestrator/backends/k8s_backend.py`) gives each
  team its own namespace for isolation; this VM only ever has one
  player, so there's nothing to isolate and no reason to replicate
  that complexity.
- **The recon Secret, every vault Secret, and the narrow privesc
  Role/RoleBinding are created by hand**, in `remote-provision.sh`, as
  the *exact same shape* the orchestrator's own
  `_create_rbac_privesc_grant` creates for a real per-team deployment:
  one `nimbus-ops-canary` Secret (flag 6) readable outright via a
  single `get` rule scoped to that one named Secret; four
  `nimbus-god-vault-{1..4}` Secrets (flags 7-10) with **no** rule
  granting them at all; and the actual over-privilege this box's whole
  chain exists to abuse -- `create`/`get`/`list` on `rolebindings` plus
  `bind`/`get`/`list` on `clusterroles`, granted to the namespace's own
  `default` ServiceAccount (the one every Pod auto-mounts unless it
  opts out).
- **The escalation itself**: that `create rolebindings` + `bind
  clusterroles` pair lets the stolen token create a RoleBinding in its
  OWN namespace referencing the built-in `cluster-admin` ClusterRole.
  RBAC is evaluated per-request against the live grant, not baked into
  the token itself, so the exact same stolen token immediately gains
  cluster-admin's full rule set -- scoped to just this one namespace --
  with no new credential needed.
- **The app's image is never pushed to a registry.** `docker build`
  produces it locally, then `docker save <image> | sudo k3s ctr images
  import -` hands it straight to k3s's own containerd, with the
  Deployment's `imagePullPolicy: Never` so kubelet doesn't try (and
  fail) to pull it from Docker Hub.
- **The Service is a NodePort, fixed at 30500**, matching this box's
  own published front door -- `boot-vm.sh` forwards the VM's host port
  5090 straight to it (not the box's own original 5000 -- that host
  port was already bound by something else on the build host; 5090
  also keeps this box's forwarded ports distinct from
  cloudbreak-expert-k8sedge's own 2227/5080).
- **`curl` is genuinely present** in the app's own `python:3.11-slim`
  image (installed explicitly in `docker/Dockerfile`), so every
  post-RCE Kubernetes API call is a plain `curl` invocation inside the
  stolen-token shell command, no raw socket work needed.

Flags are **static**, baked in once at provisioning time from a fixed
release secret (not a per-deployment secret like the orchestrator's
own per-team build uses) -- every copy of the exported OVA has the
same flags. The release secret itself is never committed;
`organizer/release-secret.txt` (gitignored) holds it, and
`organizer/verify.py` uses it to check submissions.

`verify.sh` drives the real exploit chain end-to-end entirely over
HTTP: a genuine PyYAML `!!python/object/apply:subprocess.check_output`
gadget (built via `json.dumps()`-quoting the shell command -- a JSON
string literal is also a valid YAML double-quoted flow scalar, so this
needs no guessed wire format) proves RCE and reads this box's own
local proof file, then reads the pod's own auto-mounted ServiceAccount
token and uses it to: confirm a blanket secrets `list` and an
unescalated vault-secret `get` are both correctly denied, read the one
recon Secret the narrow grant allows outright, self-escalate to
cluster-admin by creating a RoleBinding referencing the built-in
ClusterRole, then read all 4 vault Secrets with that same, now far
more powerful, token.

## Layout

```
vm/
    images/            base cloud image (downloaded, gitignored, large)
    cloud-init/        user-data.yaml, meta-data.yaml, network-config.yaml
                       (committed -- this IS the reproducible setup;
                       installs docker.io, curl, openssl -- no JDK
                       needed, this box's RCE needs nothing compiled
                       on the guest)
    seed/              generated cloud-init seed.img (gitignored)
    disks/             the VM's writable qcow2 disk (gitignored, large)
    keys/              build-only SSH keypair (gitignored -- never shared
                       with players; regenerate your own if rebuilding)
    docker-stack/      the app's own real Docker build context
                       (Dockerfile, app.py, generate_flags.py,
                       entrypoint.sh, requirements.txt) -- committed as
                       real files, not an embedded blob.
    scripts/
        create-disk.sh         build the disk + seed from the base image
        boot-vm.sh             start the VM (forwards the app's NodePort)
        stop-vm.sh             clean shutdown
        provision.sh           (host) copies docker-stack/ onto the guest,
                               then runs remote-provision.sh over SSH
        remote-provision.sh    (runs inside the VM) installs k3s, builds +
                               imports the app image, applies the real k8s
                               manifests (Secrets/Role/RoleBinding/
                               Deployment/Service). NOT confirmed safely
                               re-runnable -- rebuild the disk from
                               scratch (create-disk.sh --force) to retry.
        verify.sh               proves all 10 flags work end-to-end, incl.
                               the real PyYAML RCE and the real RBAC
                               self-escalation to cluster-admin via the
                               stolen ServiceAccount token
        export-vm.sh            snapshot + flatten to a standalone qcow2
        export-ova.sh            package that into a standard OVA
```

There is no single `box.sh` here (same as the other Kubernetes-in-VM
box) -- build through the individual steps below, since k3s's own
install + the image build are each worth watching run on their own.

## Build from source

```
cd vm
# put ubuntu-24.04-server-cloudimg-amd64.img in images/ first
# put your own ed25519 keypair in keys/ctfbuilder_ed25519[.pub],
# and reference the .pub in cloud-init/user-data.yaml
# generate a release secret: openssl rand -hex 32 > ../organizer/release-secret.txt
./scripts/create-disk.sh
./scripts/boot-vm.sh      # wait a few minutes for first boot + cloud-init
./scripts/provision.sh    # installs k3s, builds + imports the image, applies manifests
./scripts/verify.sh       # proves all 10 flags before you export anything
./scripts/export-vm.sh
./scripts/export-ova.sh
```

Before committing or uploading, run `../scripts/check-flag-leak.sh`
from the repo root to confirm no real flag value ever landed in the
tracked source tree.

## Using the pre-built OVA

Download the `.ova` from this repo's Releases page, then File > Import
Appliance in VirtualBox (or Open in VMware Workstation/Fusion). Power
it on and wait a few minutes -- installing k3s and building/starting
the app happens automatically on first boot and can take a while
depending on your hardware. Once up, the app is reachable on the VM's
forwarded port 5090 (NAT adapter -- check your hypervisor's own
port-forwarding rules for the actual mapped port). There is no
player-facing SSH foothold on this box at all -- every step past the
initial RCE happens entirely in-cluster, the same way a real attacker
pivots after landing RCE inside a pod.

**This is an intentionally vulnerable machine, and it runs a real
Kubernetes cluster as its own target. Import it only on an isolated
network/host.**
