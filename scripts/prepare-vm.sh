#!/usr/bin/env bash
# Run as root inside the Lima VM, once. Sets up everything vmleash needs:
#   - Firecracker, the jailer, the guest kernel and a base rootfs in $VL_HOME
#   - git, CA certificates and an unprivileged "agent" user inside that rootfs
#   - mitmproxy in its own virtualenv, used as the egress and credential proxy
# Firecracker files come from .cache/vm-export.tar if it exists (exported from
# an fc-surface VM), otherwise from scripts/fetch-firecracker.sh.
set -euo pipefail
VL_HOME="${VL_HOME:-/var/lib/vmleash}"
REPO="$(cd "$(dirname "$0")/.." && pwd)"
mkdir -p "$VL_HOME"
cd "$VL_HOME"

if [ ! -x bin/firecracker ]; then
  if [ -f "$REPO/.cache/vm-export.tar" ]; then
    tar -xf "$REPO/.cache/vm-export.tar" -C "$VL_HOME"
  else
    FCS_HOME="$VL_HOME" bash "$REPO/scripts/fetch-firecracker.sh"
  fi
fi

if [ ! -f base.ext4 ]; then
  cp --sparse=always rootfs.ext4 base.ext4.tmp
  truncate -s 2G base.ext4.tmp
  e2fsck -fy base.ext4.tmp >/dev/null || true
  resize2fs -f base.ext4.tmp >/dev/null
  mnt="$(mktemp -d)"
  mount -o loop base.ext4.tmp "$mnt"
  mkdir -p "$mnt/tmp" "$mnt/var/cache/apt/archives/partial" "$mnt/var/lib/apt/lists/partial" "$mnt/var/log/apt"
  chmod 1777 "$mnt/tmp"
  cleanup() { for d in dev sys proc; do umount "$mnt/$d" 2>/dev/null || true; done; umount "$mnt" 2>/dev/null || true; }
  trap cleanup EXIT
  for d in proc sys dev; do mount --bind "/$d" "$mnt/$d"; done
  cp /etc/resolv.conf "$mnt/etc/resolv.conf"
  chroot "$mnt" /bin/bash -c '
    set -e
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq
    apt-get install -y -qq --no-install-recommends git ca-certificates >/dev/null
    apt-get clean
    rm -rf /var/lib/apt/lists/*
    id agent >/dev/null 2>&1 || useradd -m -u 1500 -s /bin/bash agent
  '
  for d in dev sys proc; do umount "$mnt/$d"; done
  : > "$mnt/etc/resolv.conf"
  mkdir -p "$mnt/vmleash" "$mnt/work"
  install -m 0755 "$REPO/guest/init.sh" "$mnt/vmleash/init.sh"
  umount "$mnt"
  trap - EXIT
  rmdir "$mnt"
  mv base.ext4.tmp base.ext4
fi

# The guest init script changes more often than the rootfs, so refresh it
# every time this script runs.
mnt="$(mktemp -d)"
mount -o loop base.ext4 "$mnt"
install -m 0755 "$REPO/guest/init.sh" "$mnt/vmleash/init.sh"
umount "$mnt"
rmdir "$mnt"

if [ ! -x /opt/vmleash-venv/bin/mitmdump ]; then
  python3 -m venv /opt/vmleash-venv
  /opt/vmleash-venv/bin/pip install -q "mitmproxy>=11,<13"
fi
# mitmproxy makes its CA on first start; do it once so the cert exists.
if [ ! -f /root/.mitmproxy/mitmproxy-ca-cert.pem ]; then
  timeout 5 /opt/vmleash-venv/bin/mitmdump --listen-port 18999 >/dev/null 2>&1 || true
fi

echo "vmleash VM ready:"
echo "  firecracker $("$VL_HOME/bin/firecracker" --version | head -1 | awk '{print $2}')"
echo "  mitmproxy   $(/opt/vmleash-venv/bin/mitmdump --version | head -1)"
ls -lh "$VL_HOME/base.ext4" /root/.mitmproxy/mitmproxy-ca-cert.pem
