#!/bin/sh
# PID 1 inside a vmleash microVM.
# /dev/vdb is the task's workspace drive: the repo copy in /work/repo and the
# task files in /work/.vmleash (run.sh, env, ca.pem). The guest has one
# network interface whose only reachable address is the proxy on the host
# side of the tap. There is no default route and no DNS server.
mount -t proc proc /proc
mount -t sysfs sys /sys
mount -t tmpfs tmp /tmp
mount -t devtmpfs dev /dev 2>/dev/null
mkdir -p /work
mount /dev/vdb /work
T=/work/.vmleash
echo "VMLEASH_BOOTED"

# shellcheck disable=SC1091
. "$T/env"
export HOME=/home/agent HTTPS_PROXY HTTP_PROXY https_proxy http_proxy NO_PROXY no_proxy
export SSL_CERT_FILE="$T/ca.pem" REQUESTS_CA_BUNDLE="$T/ca.pem" NODE_EXTRA_CA_CERTS="$T/ca.pem" GIT_SSL_CAINFO="$T/ca.pem"
for name in $VMLEASH_CREDENTIALS; do
  eval "export VMLEASH_TOKEN_$(echo "$name" | tr 'a-z-' 'A-Z_')=\"\$(cat $T/tokens/$name)\""
done

chown -R 1500:1500 /work/repo
echo "VMLEASH_TASK_START"
timeout --kill-after=3 "$VMLEASH_TIMEOUT" su -s /bin/sh agent -c "cd /work/repo && sh $T/run.sh" > "$T/output.log" 2>&1
echo "$?" > "$T/exit_code"
echo "VMLEASH_TASK_END exit=$(cat $T/exit_code)"
# Anything the agent left running (background jobs, a killed command's
# children) would keep /work busy, so stop it before unmounting.
pkill -9 -u agent 2>/dev/null
sleep 0.3
sync
umount /work 2>/dev/null || mount -o remount,ro /work
echo b > /proc/sysrq-trigger
