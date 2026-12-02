#!/usr/bin/env bash
# boot-vm.sh — starts this box's VM. Two forwarded ports:
#   2237 -> guest 22    (ctfbuilder, build/provisioning only)
#   5090 -> guest 30500 (the app's own k8s Service, type NodePort,
#                         fixed at 30500 -- host port 5090 instead of
#                         the box's own original 5000, since 5000 was
#                         already bound by something else pre-existing
#                         on this shared build host; 5090 also avoids
#                         cloudbreak-expert-k8sedge's own 2227/5080)
# A real single-node k3s cluster runs inside this VM as the
# deliberately-vulnerable target -- not as this box's own deployment
# mechanism. See vm/README.md.
set -euo pipefail
cd "$(dirname "$0")/.."

DISK="disks/cb-god-clusterbreak.qcow2"
SEED="seed/seed.img"
PIDFILE="disks/vm.pid"
MONITOR="disks/monitor.sock"
LOG="logs/vm-console.log"

if [ ! -f "$DISK" ] || [ ! -f "$SEED" ]; then
  echo "Missing $DISK or $SEED. Run ./scripts/create-disk.sh first." >&2
  exit 1
fi

if [ -f "$PIDFILE" ] && kill -0 "$(cat "$PIDFILE")" 2>/dev/null; then
  echo "VM already running (pid $(cat "$PIDFILE"))." >&2
  exit 1
fi

mkdir -p logs

ACCEL="tcg"
if [ -r /dev/kvm ] && [ -w /dev/kvm ]; then
  ACCEL="kvm"
fi
echo "Using acceleration: $ACCEL"

qemu-system-x86_64 \
  -name cb-god-clusterbreak \
  -machine type=q35,accel=$ACCEL \
  -cpu max \
  -m 3072 \
  -smp 2 \
  -drive file="$DISK",if=virtio,format=qcow2,discard=unmap,detect-zeroes=unmap \
  -drive file="$SEED",if=virtio,format=raw \
  -netdev user,id=net0,hostfwd=tcp:127.0.0.1:2237-:22,hostfwd=tcp:127.0.0.1:5090-:30500 \
  -device virtio-net-pci,netdev=net0 \
  -display none \
  -serial file:"$LOG" \
  -monitor unix:"$MONITOR",server,nowait \
  -pidfile "$PIDFILE" \
  -daemonize

echo "VM starting (pid $(cat "$PIDFILE"))."
echo "Console log: vm/$LOG"
echo "SSH (build/provisioning only): ssh -i keys/ctfbuilder_ed25519 -p 2237 ctfbuilder@127.0.0.1"
echo "App (once provisioned): http://127.0.0.1:5090/"
echo "Stop with: ./scripts/stop-vm.sh"
