# Cloudbreak Pipeline -- Clusterbreak

![banner](banner.jpeg)

**Difficulty: God tier (final capstone).** The eighth and final box of
**Cloudbreak Pipeline**, a new 8-tier red-team game -- a separate
ladder from [The Halcyon Protocol](https://github.com/A3lxq?tab=repositories&q=synnefo-)
series. The hardest, most novel finale in either new game: a real
Kubernetes RBAC privilege-escalation chain to cluster-admin.

This box: a small "cluster config preview" tool parses pasted YAML
using PyYAML's full, non-safe `yaml.Loader` -- a real, well-known
CVE-class misuse that happily constructs and calls arbitrary
importable Python callables via `!!python/object/apply:` tags. That
RCE steals the pod's own auto-mounted ServiceAccount token, which has
been deliberately over-granted: `create` on `rolebindings` plus `bind`
on `clusterroles`, and nothing else (no generic Secret access at all).
That pair is a genuine, well-known Kubernetes RBAC escalation
primitive -- the stolen token can create a RoleBinding in its OWN
namespace referencing the built-in `cluster-admin` ClusterRole, which
immediately grants that ClusterRole's full rule set scoped to just
that namespace. Everything past the initial RCE happens entirely
in-cluster: every escalation step is itself another RCE call hitting
`https://kubernetes.default.svc` with the stolen token, exactly the
way a real attacker pivots after landing RCE inside a pod. 10 real
flags, no decoys.

A real finding confirmed while building this box, not assumed: the
escalation genuinely stays namespace-scoped. A different namespace's
identically-shaped Secret remains unreadable even after the
self-escalation to "cluster-admin" succeeds -- confirmed by direct,
stolen-token-only `curl` calls against a real cluster, both before
this box existed and again as a permanent regression check in its own
automated test suite.

> "I wrote this ticket the week they let me go. I don't know if
> anyone ever read it. If you're reading this now, you're the
> first." — Dana Okafor's final note, Ticket 8; see
> [`STORY.md`](STORY.md) for the full case file.

## Running it

This box is built and provisioned per-team by
[ctf-orchestrator](https://github.com/A3lxq/CTF-orchestrator)
(Kubernetes backend only -- there's no Docker-backend equivalent at
all, since the whole point is a real Kubernetes RBAC model) -- this
repo holds the box's own source (`docker/Dockerfile`,
`docker/entrypoint.sh`, the per-team `CTF_SECRET`/HMAC flag scheme)
which the orchestrator pulls in as a git submodule under its own
`boxes-src/cloudbreak-god-clusterbreak/`. The RBAC grant itself
(the Role/RoleBinding/Secrets) is created by the orchestrator's own
Kubernetes backend at provision time, not by anything in this image.

To build the image standalone for testing (it needs the orchestrator's
own RBAC grant to do anything interesting -- see
`ctf-orchestrator/orchestrator/backends/k8s_backend.py`'s
`_create_rbac_privesc_grant`):
```bash
cd docker
docker build -t ctf-boxes/cloudbreak-god-clusterbreak:latest .
```

## More

- [`STORY.md`](STORY.md) — the in-universe case file
