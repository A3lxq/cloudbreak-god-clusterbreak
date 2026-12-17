# Cloudbreak Pipeline — Clusterbreak — live-platform walkthrough

**Not independently verified here.** This box is Kubernetes-backend-
only (no Docker-backend equivalent at all — it needs the orchestrator's
own RBAC grant, created at provision time by
`k8s_backend.py`'s `_create_rbac_privesc_grant`, which this box's own
image cannot even partially demonstrate standalone). This environment
has a real `k3s` cluster running on the host, but its kubeconfig at
`/etc/rancher/k3s/k3s.yaml` is root-owned (mode 600) with no
passwordless sudo available to this session, so the orchestrator's
`KubernetesBackend` could not be exercised at all here — not even the
partial standalone check that was possible for `cloudbreak-expert-k8sedge`.

The documented chain, per this box's own README and
`tests/test_phase25_cloudbreak_god_clusterbreak.py::test_full_ten_flag_chain`
(kubernetes-parametrized only, not run here): a "cluster config
preview" tool's unsafe `yaml.Loader` gives RCE via
`!!python/object/apply:`, which steals the pod's own over-granted
ServiceAccount token (`create` on `rolebindings` + `bind` on
`clusterroles`, nothing else), which the chain then uses to create a
RoleBinding in its own namespace against the built-in `cluster-admin`
ClusterRole — a real, well-known Kubernetes RBAC escalation primitive,
confirmed namespace-scoped (a different namespace's identically-shaped
Secret stays unreadable even post-escalation) directly against a real
cluster when this box was originally built, and re-checked by its own
test suite every time it runs with real cluster access.

The Docker image builds clean and the box's spec loads correctly
through `orchestrator.boxes.registry.BoxRegistry`. Flag this to
whoever has kubeconfig access on the real deployment host for a full
live run before this box goes live — this is the hardest, most novel
box in the game and deserves a real end-to-end confirmation, not just
a registry/build-level check.
