"""VM side: run one task in a Firecracker microVM. Runs as root inside the
Lima VM, started by the Mac CLI with:

    sudo python3 -m vmleash.runner <task_dir>      (secrets JSON on stdin)

Steps: build the workspace drive, make a tap device that can reach nothing
but the proxy, start the proxy, boot the microVM under the jailer, wait,
copy the workspace back out, and tear everything down.
"""

from __future__ import annotations

import json
import os
import random
import shutil
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

from .policy import Policy, placeholder

VL_HOME = Path(os.environ.get("VL_HOME", "/var/lib/vmleash"))
JAIL_BASE = Path("/srv/vmleash/jail")
RUN_BASE = Path("/run/vmleash")
MITMDUMP = "/opt/vmleash-venv/bin/mitmdump"
CA_CERT = Path("/root/.mitmproxy/mitmproxy-ca-cert.pem")
FC_UID = 10000
PROXY_PORT = 8080
SRC = Path(__file__).resolve().parents[1]


def sh(*cmd: str, check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, check=check, capture_output=True, text=True)


def _free_subnet() -> int:
    used = sh("ip", "-o", "addr", "show").stdout
    choices = [n for n in range(10, 250) if f"172.30.{n}.1/" not in used]
    return random.choice(choices)


class Task:
    def __init__(self, task_dir: Path, secrets: dict[str, str], extra_hosts: dict[str, str] | None = None,
                 upstream_ca: str | None = None):
        self.dir = task_dir
        self.spec = json.loads((task_dir / "task.json").read_text())
        self.id = self.spec["id"]
        self.policy_dict = self.spec["policy"]
        self.secrets = secrets
        self.extra_hosts = extra_hosts or {}
        self.upstream_ca = upstream_ca
        self.n = _free_subnet()
        self.tap = f"vl{self.n}"
        self.host_ip = f"172.30.{self.n}.1"
        self.guest_ip = f"172.30.{self.n}.2"
        self.run = RUN_BASE / self.id
        self.jail = JAIL_BASE / "firecracker" / self.id
        self.root = self.jail / "root"
        self.proxy: subprocess.Popen | None = None
        self.echo: subprocess.Popen | None = None
        self.echo_secret: str | None = None
        self.rules: list[list[str]] = []

    # ---------------------------------------------------------- workspace
    def build_workspace(self) -> None:
        ws = self.run / "ws"
        shutil.copytree(self.dir / "in", ws / "repo", symlinks=True)
        t = ws / ".vmleash"
        (t / "tokens").mkdir(parents=True)
        (t / "run.sh").write_text(self.spec["script"])
        shutil.copy(CA_CERT, t / "ca.pem")
        names = [c["name"] for c in self.policy_dict.get("credentials", [])]
        self.tokens = {name: placeholder(name, self.id) for name in names}
        for name, tok in self.tokens.items():
            (t / "tokens" / name).write_text(tok)
        proxy = f"http://{self.host_ip}:{PROXY_PORT}"
        timeout = self.policy_dict["limits"]["timeout_seconds"]
        (t / "env").write_text(
            f"HTTPS_PROXY={proxy}\nHTTP_PROXY={proxy}\nhttps_proxy={proxy}\nhttp_proxy={proxy}\n"
            f"NO_PROXY=\nno_proxy=\nVMLEASH_TIMEOUT={timeout}\nVMLEASH_CREDENTIALS=\"{' '.join(names)}\"\n"
            f"VMLEASH_TASK_ID={self.id}\n"
        )
        used = int(sh("du", "-sm", str(ws)).stdout.split()[0])
        size = max(256, used * 2 + 128)
        self.root.mkdir(parents=True)
        img = self.root / "work.ext4"
        sh("truncate", "-s", f"{size}M", str(img))
        sh("mkfs.ext4", "-q", "-d", str(ws), str(img))
        shutil.copy(VL_HOME / "vmlinux", self.root / "vmlinux")
        sh("cp", "--sparse=always", str(VL_HOME / "base.ext4"), str(self.root / "rootfs.ext4"))

    # ---------------------------------------------------------- network
    def _rule(self, *args: str) -> None:
        sh("iptables", "-I", *args)
        self.rules.append(list(args))

    def build_network(self) -> None:
        sh("ip", "tuntap", "add", "dev", self.tap, "mode", "tap", "user", str(FC_UID))
        sh("ip", "addr", "add", f"{self.host_ip}/30", "dev", self.tap)
        sh("ip", "link", "set", self.tap, "up")
        # Inserted in reverse: the ACCEPT ends up above the DROPs.
        self._rule("FORWARD", "-i", self.tap, "-j", "DROP")
        self._rule("FORWARD", "-o", self.tap, "-j", "DROP")
        self._rule("INPUT", "-i", self.tap, "-j", "DROP")
        self._rule("INPUT", "-i", self.tap, "-p", "tcp", "-d", self.host_ip, "--dport", str(PROXY_PORT), "-j", "ACCEPT")
        self._rule("INPUT", "-i", self.tap, "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT")

    def start_proxy(self) -> None:
        cfg = self.run / "proxy.json"
        audit = self.run / "network.jsonl"
        creds = self.policy_dict.get("credentials", [])
        cfg.write_text(json.dumps({
            "policy": self.policy_dict,
            "tokens": self.tokens,
            "secrets": {c["name"]: self.secrets.get(c["name"], "") for c in creds},
            "audit": str(audit),
        }))
        os.chmod(cfg, 0o600)
        args = [MITMDUMP, "-q", "--listen-host", self.host_ip, "--listen-port", str(PROXY_PORT),
                "-s", str(SRC / "vmleash" / "guestproxy.py"), "--set", "connection_strategy=lazy"]
        if self.upstream_ca:
            args += ["--set", f"ssl_verify_upstream_trusted_ca={self.upstream_ca}"]
        env = dict(os.environ, VMLEASH_PROXY_CONFIG=str(cfg))
        self.proxy = subprocess.Popen(args, env=env, stdout=open(self.run / "proxy.log", "w"), stderr=subprocess.STDOUT)
        for _ in range(100):
            try:
                socket.create_connection((self.host_ip, PROXY_PORT), timeout=0.2).close()
                return
            except OSError:
                if self.proxy.poll() is not None:
                    raise RuntimeError("proxy exited: " + (self.run / "proxy.log").read_text()[-2000:])
                time.sleep(0.1)
        raise RuntimeError("proxy did not start")

    # ---------------------------------------------------------- microVM
    def boot(self) -> tuple[int | None, float, bool]:
        lim = self.policy_dict["limits"]
        mac = "06:00:ac:1e:%02x:02" % self.n
        boot_args = (f"console=ttyS0 reboot=k panic=1 quiet init=/vmleash/init.sh "
                     f"ip={self.guest_ip}::{self.host_ip}:255.255.255.252::eth0:off")
        (self.root / "vm.json").write_text(json.dumps({
            "boot-source": {"kernel_image_path": "vmlinux", "boot_args": boot_args},
            "drives": [
                {"drive_id": "rootfs", "path_on_host": "rootfs.ext4", "is_root_device": True, "is_read_only": False},
                {"drive_id": "work", "path_on_host": "work.ext4", "is_root_device": False, "is_read_only": False},
            ],
            "network-interfaces": [{"iface_id": "eth0", "host_dev_name": self.tap, "guest_mac": mac}],
            "machine-config": {"vcpu_count": lim["vcpus"], "mem_size_mib": lim["memory_mib"]},
        }))
        sh("chown", "-R", f"{FC_UID}:{FC_UID}", str(self.root))
        console = open(self.dir / "console.log", "w")
        start = time.time()
        p = subprocess.Popen(
            [str(VL_HOME / "bin" / "jailer"), "--id", self.id, "--exec-file", str(VL_HOME / "bin" / "firecracker"),
             "--uid", str(FC_UID), "--gid", str(FC_UID), "--chroot-base-dir", str(JAIL_BASE),
             "--cgroup-version", "2", "--new-pid-ns", "--", "--config-file", "vm.json", "--no-api"],
            stdout=console, stderr=subprocess.STDOUT, start_new_session=True,
        )
        deadline = start + lim["timeout_seconds"] + 90
        timed_out = False
        while p.poll() is None:
            if time.time() > deadline:
                timed_out = True
                os.killpg(p.pid, signal.SIGKILL)
                subprocess.run(["pkill", "-9", "-f", f"--id {self.id}"], check=False)
                break
            time.sleep(0.2)
        p.wait()
        # With --new-pid-ns the jailer exits after starting the VMM; wait for the VMM too.
        pid_file = self.root / "firecracker.pid"
        while pid_file.exists():
            try:
                pid = int(pid_file.read_text().strip())
                os.kill(pid, 0)
            except (ValueError, ProcessLookupError, PermissionError):
                break
            if time.time() > deadline:
                timed_out = True
                os.kill(pid, signal.SIGKILL)
                break
            time.sleep(0.2)
        return p.returncode, time.time() - start, timed_out

    def collect(self) -> int | None:
        mnt = self.run / "mnt"
        mnt.mkdir()
        img = str(self.root / "work.ext4")
        # If the guest died before unmounting, the journal needs a replay that
        # a read-only mount cannot do. The VM is gone, so repairing is safe.
        if sh("mount", "-o", "loop,ro", img, str(mnt), check=False).returncode != 0:
            sh("e2fsck", "-fy", img, check=False)
            sh("mount", "-o", "loop,ro", img, str(mnt))
        try:
            out = self.dir / "out"
            if out.exists():
                shutil.rmtree(out)
            shutil.copytree(mnt / "repo", out, symlinks=True)
            t = mnt / ".vmleash"
            if (t / "output.log").exists():
                shutil.copy(t / "output.log", self.dir / "output.log")
            code = int((t / "exit_code").read_text().strip()) if (t / "exit_code").exists() else None
        finally:
            sh("umount", str(mnt), check=False)
        return code

    def teardown(self) -> None:
        if self.echo and self.echo.poll() is None:
            self.echo.terminate()
        if self.proxy and self.proxy.poll() is None:
            self.proxy.terminate()
            try:
                self.proxy.wait(5)
            except subprocess.TimeoutExpired:
                self.proxy.kill()
        for args in reversed(self.rules):
            sh("iptables", "-D", *args, check=False)
        sh("ip", "link", "del", self.tap, check=False)
        audit = self.run / "network.jsonl"
        if audit.exists():
            shutil.copy(audit, self.dir / "network.jsonl")
        shutil.rmtree(self.jail, ignore_errors=True)
        shutil.rmtree(self.run, ignore_errors=True)  # removes proxy.json with the secrets

    def start_echo(self) -> None:
        env = dict(os.environ, PYTHONPATH=str(SRC), VMLEASH_ECHO_SECRET=self.echo_secret or "")
        self.echo = subprocess.Popen([sys.executable, "-m", "vmleash.echo"], env=env,
                                     stdout=subprocess.DEVNULL, stderr=open(self.run / "echo.log", "w"))
        for _ in range(50):
            try:
                socket.create_connection(("127.0.0.1", 443), timeout=0.2).close()
                return
            except OSError:
                time.sleep(0.1)
        raise RuntimeError("echo server did not start")

    def go(self) -> dict:
        self.run.mkdir(parents=True)
        os.chmod(self.run, 0o700)
        for host, ip in self.extra_hosts.items():
            _ensure_host(host, ip)
        result = {"id": self.id, "started": time.strftime("%Y-%m-%dT%H:%M:%S%z")}
        try:
            self.build_workspace()
            self.build_network()
            if self.echo_secret is not None:
                self.start_echo()
            self.start_proxy()
            rc, seconds, timed_out = self.boot()
            result.update(vmm_exit=rc, seconds=round(seconds, 1), timed_out=timed_out)
            result["exit_code"] = self.collect()
        except Exception as e:  # report, then still tear down
            result["error"] = f"{type(e).__name__}: {e}"
        finally:
            self.teardown()
        result["network"] = _summarize(self.dir / "network.jsonl")
        (self.dir / "result.json").write_text(json.dumps(result, indent=2) + "\n")
        return result


def _ensure_host(host: str, ip: str) -> None:
    hosts = Path("/etc/hosts")
    if f" {host}" not in hosts.read_text():
        with hosts.open("a") as f:
            f.write(f"{ip} {host}\n")


def _summarize(audit: Path) -> dict:
    counts: dict[str, int] = {}
    if audit.exists():
        for line in audit.read_text().splitlines():
            action = json.loads(line).get("action", "?")
            counts[action] = counts.get(action, 0) + 1
    return counts


def main() -> int:
    task_dir = Path(sys.argv[1]).resolve()
    payload = json.loads(sys.stdin.read() or "{}")
    task = Task(task_dir, payload.get("secrets", {}), payload.get("hosts"), payload.get("upstream_ca"))
    task.echo_secret = payload.get("echo_secret")
    result = task.go()
    print(json.dumps(result))
    return 0 if "error" not in result else 1


if __name__ == "__main__":
    raise SystemExit(main())
