#!/usr/bin/env bash
# Run inside the Lima VM. Downloads the latest Firecracker release plus the
# guest kernel and Ubuntu rootfs that Firecracker's own CI uses, following the
# project's getting-started guide. Everything goes to $FCS_HOME (VM disk, not
# the shared folder), because the jailer needs mknod and loop mounts there.
set -euo pipefail

FCS_HOME="${FCS_HOME:-/var/lib/fcsurface}"
ARCH="$(uname -m)"
sudo mkdir -p "$FCS_HOME"
sudo chown "$(id -u):$(id -g)" "$FCS_HOME"
cd "$FCS_HOME"

release_url="https://github.com/firecracker-microvm/firecracker/releases"
version="$(basename "$(curl -fsSLI -o /dev/null -w '%{url_effective}' "$release_url/latest")")"
echo "firecracker release: $version"

if [ ! -x "bin/firecracker" ]; then
  curl -fsSL -o fc.tgz "$release_url/download/$version/firecracker-$version-$ARCH.tgz"
  tar -xzf fc.tgz
  mkdir -p bin
  mv "release-$version-$ARCH/firecracker-$version-$ARCH" bin/firecracker
  mv "release-$version-$ARCH/jailer-$version-$ARCH" bin/jailer
  # Keep the seccomp filter JSON if the release ships one, for the README.
  find "release-$version-$ARCH" -name '*.json' -exec cp {} . \; || true
  rm -rf fc.tgz "release-$version-$ARCH"
fi
echo "$version" > VERSION

s3="http://spec.ccfc.min.s3.amazonaws.com"
list_keys() { curl -fsSL "$s3/?prefix=firecracker-ci/$1/$ARCH/$2&list-type=2" | grep -oP '(?<=<Key>)[^<]+' || true; }

# The CI folder for a new release is often not uploaded yet (v1.18 had none in
# Dec 2026). Use the release's own folder if it has a kernel, otherwise the
# newest plain vX.Y folder that does.
ci="${version%.*}"
if [ -z "$(list_keys "$ci" vmlinux-)" ]; then
  for cand in $(curl -fsSL "$s3/?prefix=firecracker-ci/&list-type=2&delimiter=/" \
      | grep -oP '(?<=<Prefix>)firecracker-ci/v[0-9]+\.[0-9]+(?=/</Prefix>)' \
      | sed 's#firecracker-ci/##' | sort -rV); do
    if [ -n "$(list_keys "$cand" vmlinux-)" ]; then ci="$cand"; break; fi
  done
fi
echo "guest images from CI folder: $ci"
echo "$ci" > CI_FOLDER
latest_key() { list_keys "$ci" "$1" | grep -E "^firecracker-ci/$ci/$ARCH/$2\$" | sort -V | tail -1; }

if [ ! -f vmlinux ]; then
  key="$(latest_key 'vmlinux-' 'vmlinux-[0-9]+\.[0-9]+\.[0-9]{1,3}')"
  echo "kernel: $key"
  curl -fsSL -o vmlinux "https://s3.amazonaws.com/spec.ccfc.min/$key"
  echo "$key" > KERNEL
fi

if [ ! -f rootfs.ext4 ]; then
  key="$(latest_key 'ubuntu-' 'ubuntu-[0-9]+\.[0-9]+\.squashfs')"
  echo "rootfs: $key"
  curl -fsSL -o rootfs.squashfs "https://s3.amazonaws.com/spec.ccfc.min/$key"
  echo "$key" > ROOTFS
  sudo rm -rf squashfs-root
  sudo unsquashfs -q rootfs.squashfs
  sudo chown -R root:root squashfs-root
  truncate -s 1G rootfs.ext4
  sudo mkfs.ext4 -q -d squashfs-root -F rootfs.ext4
  sudo rm -rf squashfs-root rootfs.squashfs
fi

ls -lh "$FCS_HOME" "$FCS_HOME/bin"
bin/firecracker --version | head -1
