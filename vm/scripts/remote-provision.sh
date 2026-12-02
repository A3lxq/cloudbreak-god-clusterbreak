#!/usr/bin/env bash
# remote-provision.sh — runs INSIDE the guest (invoked by provision.sh
# over SSH as ctfbuilder, with sudo). This box's whole point is a real
# Kubernetes RBAC privilege-escalation chain -- there's no Docker-
# backend equivalent at all -- so this VM runs a real, single-node k3s
# cluster as the deliberately-vulnerable target, not as this box's own
# deployment mechanism. Docker (already installed by cloud-init) is
# used purely to BUILD the app's image; k3s's own embedded containerd
# is what actually runs it, imported directly with no registry
# involved (same "no registry needed for a single-node lab" approach
# already used by cloudbreak-expert-k8sedge).
#
# The orchestrator's own Kubernetes backend normally creates this
# box's recon Secret, every "vault" Secret, and the narrow privesc
# Role/RoleBinding at provision time (see
# ctf-orchestrator/orchestrator/backends/k8s_backend.py's
# _create_rbac_privesc_grant) -- this script replicates that exact
# grant by hand, once, directly against this VM's own k3s API, since
# there's no orchestrator here to do it automatically. Everything
# runs in the "default" namespace -- there's only ever one player per
# VM, so the orchestrator's own per-team namespace isolation has
# nothing to isolate here.
#
# NOT confirmed safely re-runnable -- rebuild the disk from scratch
# (create-disk.sh --force) to retry after a failure.
#
# Flags are STATIC (release-secret-derived), same convention as every
# other box in this series.
set -euo pipefail

: "${RELEASE_SECRET:?RELEASE_SECRET must be passed in (never hardcode it here -- this script is public)}"

flag() {
    local n="$1"
    printf '%s' "cloudbreak-god-clusterbreak:${n}" \
        | openssl dgst -sha256 -hmac "${RELEASE_SECRET}" -hex \
        | sed 's/^.*= //' \
        | cut -c1-10 \
        | xargs -I{} printf 'HLC{%s}' {}
}

echo "== Installing k3s (real single-node Kubernetes) =="
curl -sfL https://get.k3s.io | sh -
for i in $(seq 1 60); do
    sudo k3s kubectl get nodes 2>/dev/null | grep -q " Ready" && break
    sleep 2
    [ "$i" -eq 60 ] && { echo "k3s node never became Ready" >&2; exit 1; }
done
echo "k3s node is Ready."

echo "== Letting ctfbuilder run kubectl without sudo (build/debug convenience only --" \
     "== players never get a shell on this VM at all) =="
sudo mkdir -p /home/ctfbuilder/.kube
sudo k3s kubectl config view --raw | sudo tee /home/ctfbuilder/.kube/config >/dev/null
sudo chown -R ctfbuilder:ctfbuilder /home/ctfbuilder/.kube
sudo chmod 600 /home/ctfbuilder/.kube/config
export KUBECONFIG=/home/ctfbuilder/.kube/config
sudo ln -sf /usr/local/bin/kubectl /usr/local/bin/k >/dev/null 2>&1 || true

echo "== Building the app's image =="
cd /opt/clusterbreak
sudo docker build -t cb-god-clusterbreak:latest -f docker/Dockerfile .

echo "== Importing the built image into k3s's own containerd (no registry) =="
sudo docker save cb-god-clusterbreak:latest | sudo k3s ctr images import -

echo "== Computing the recon Secret (flag 6) and the 4 vault Secrets (flags 7-10) =="
RECON_VALUE="$(flag 6)"
VAULT1_VALUE="$(flag 7)"
VAULT2_VALUE="$(flag 8)"
VAULT3_VALUE="$(flag 9)"
VAULT4_VALUE="$(flag 10)"

echo "== Applying the real k8s manifests -- recon Secret + 4 vault Secrets + the =="
echo "== narrow privesc Role/RoleBinding (the exact same grant shape =="
echo "== orchestrator/backends/k8s_backend.py's own _create_rbac_privesc_grant =="
echo "== creates for a real per-team deployment: get on the recon Secret alone, =="
echo "== plus create/get/list on rolebindings and bind/get/list on clusterroles -- =="
echo "== no generic 'secrets' access at all) + Deployment + Service =="
cat <<EOF | kubectl apply -f -
apiVersion: v1
kind: Secret
metadata:
  name: nimbus-ops-canary
  namespace: default
stringData:
  value: "${RECON_VALUE}"
---
apiVersion: v1
kind: Secret
metadata:
  name: nimbus-god-vault-1
  namespace: default
stringData:
  value: "${VAULT1_VALUE}"
---
apiVersion: v1
kind: Secret
metadata:
  name: nimbus-god-vault-2
  namespace: default
stringData:
  value: "${VAULT2_VALUE}"
---
apiVersion: v1
kind: Secret
metadata:
  name: nimbus-god-vault-3
  namespace: default
stringData:
  value: "${VAULT3_VALUE}"
---
apiVersion: v1
kind: Secret
metadata:
  name: nimbus-god-vault-4
  namespace: default
stringData:
  value: "${VAULT4_VALUE}"
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: cloudbreak-god-clusterbreak-narrow
  namespace: default
rules:
  - apiGroups: [""]
    resources: ["secrets"]
    resourceNames: ["nimbus-ops-canary"]
    verbs: ["get"]
  - apiGroups: ["rbac.authorization.k8s.io"]
    resources: ["rolebindings"]
    verbs: ["create", "get", "list"]
  - apiGroups: ["rbac.authorization.k8s.io"]
    resources: ["clusterroles"]
    verbs: ["bind", "get", "list"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: cloudbreak-god-clusterbreak-narrow-binding
  namespace: default
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: Role
  name: cloudbreak-god-clusterbreak-narrow
subjects:
  - kind: ServiceAccount
    name: default
    namespace: default
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: cluster-tools
  namespace: default
spec:
  replicas: 1
  selector:
    matchLabels:
      app: cluster-tools
  template:
    metadata:
      labels:
        app: cluster-tools
    spec:
      serviceAccountName: default
      containers:
        - name: cluster-tools
          image: cb-god-clusterbreak:latest
          imagePullPolicy: Never
          ports:
            - containerPort: 5000
          env:
            - name: CTF_SECRET
              value: "${RELEASE_SECRET}"
---
apiVersion: v1
kind: Service
metadata:
  name: cluster-tools
  namespace: default
spec:
  type: NodePort
  selector:
    app: cluster-tools
  ports:
    - port: 5000
      targetPort: 5000
      nodePort: 30500
EOF

echo "== Waiting for the cluster-tools pod to be Ready =="
kubectl -n default wait --for=condition=Ready pod -l app=cluster-tools --timeout=120s

echo "[remote-provision] cloudbreak-god-clusterbreak ready."
