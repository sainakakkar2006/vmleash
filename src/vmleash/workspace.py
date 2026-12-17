"""Mac side: copy a repo into a task folder, compare what the task changed,
and apply the changes back only when asked.

The real repo is never mounted into the VM. A task gets a copy. Changes come
back as a list you read first, and `apply` refuses to write over a file that
changed in the real repo since the copy was made.
"""

from __future__ import annotations

import difflib
import hashlib
import json
import os
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

SKIP_DIRS = {".git", ".vmleash"}


def _sha(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def list_files(repo: Path) -> list[str]:
    """Files to copy: git's view (tracked plus untracked, not ignored) when
    the folder is a git repo, otherwise every regular file outside .git."""
    try:
        out = subprocess.run(
            ["git", "-C", str(repo), "ls-files", "-co", "--exclude-standard", "-z"],
            capture_output=True,
            check=True,
        ).stdout
        names = [n for n in out.decode().split("\0") if n]
    except (subprocess.CalledProcessError, FileNotFoundError):
        names = []
        for root, dirs, files in os.walk(repo):
            dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
            for f in files:
                names.append(str(Path(root, f).relative_to(repo)))
    keep = []
    for n in sorted(set(names)):
        p = repo / n
        if p.is_symlink() or not p.is_file():
            continue
        if n.split("/", 1)[0] in SKIP_DIRS:
            continue
        keep.append(n)
    return keep


def snapshot(repo: Path, task_dir: Path) -> dict[str, str]:
    """Copy the repo into task_dir/in and write task_dir/manifest.json with
    the hash of every file as it was in the real repo."""
    repo = repo.resolve()
    dest = task_dir / "in"
    dest.mkdir(parents=True, exist_ok=False)
    manifest = {}
    for name in list_files(repo):
        src = repo / name
        target = dest / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, target)
        manifest[name] = _sha(src)
    (task_dir / "manifest.json").write_text(json.dumps({"repo": str(repo), "files": manifest}, indent=1))
    return manifest


def _tree(root: Path) -> dict[str, Path]:
    found = {}
    if not root.exists():
        return found
    for dirpath, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for f in files:
            p = Path(dirpath, f)
            found[str(p.relative_to(root))] = p
        for d in list(dirs):
            p = Path(dirpath, d)
            if p.is_symlink():  # os.walk does not descend into it; still report it
                found[str(p.relative_to(root))] = p
    return found


@dataclass
class Change:
    path: str
    kind: str  # added, modified, deleted, refused
    note: str = ""


def changes(task_dir: Path) -> list[Change]:
    before, after = _tree(task_dir / "in"), _tree(task_dir / "out")
    out: list[Change] = []
    for name in sorted(set(before) | set(after)):
        a = after.get(name)
        if a is not None and a.is_symlink():
            out.append(Change(name, "refused", f"symlink to {os.readlink(a)}; vmleash never applies symlinks"))
            continue
        if not _safe_name(name):
            out.append(Change(name, "refused", "path leaves the repo"))
            continue
        if name not in after:
            out.append(Change(name, "deleted"))
        elif name not in before:
            out.append(Change(name, "added"))
        elif _sha(before[name]) != _sha(a):
            out.append(Change(name, "modified"))
    return out


def _safe_name(name: str) -> bool:
    parts = Path(name).parts
    return not Path(name).is_absolute() and ".." not in parts and parts[0] not in SKIP_DIRS


def unified_diff(task_dir: Path, change: Change, limit: int = 400) -> str:
    def lines(p: Path) -> list[str] | None:
        try:
            return p.read_text().splitlines(keepends=True)
        except (UnicodeDecodeError, FileNotFoundError, IsADirectoryError):
            return None

    a = lines(task_dir / "in" / change.path) if change.kind != "added" else []
    b = lines(task_dir / "out" / change.path) if change.kind != "deleted" else []
    if a is None or b is None:
        return f"Binary file {change.path} {change.kind}\n"
    diff = list(difflib.unified_diff(a, b, f"a/{change.path}", f"b/{change.path}"))
    if len(diff) > limit:
        diff = diff[:limit] + [f"... {len(diff) - limit} more diff lines\n"]
    return "".join(diff)


class Conflict(Exception):
    pass


def apply(task_dir: Path, repo: Path | None = None, force: bool = False) -> list[Change]:
    """Write the task's changes into the real repo. Refuses (unless force)
    when a target file changed in the real repo after the snapshot."""
    meta = json.loads((task_dir / "manifest.json").read_text())
    repo = Path(repo or meta["repo"]).resolve()
    manifest: dict[str, str] = meta["files"]
    todo = [c for c in changes(task_dir) if c.kind in ("added", "modified", "deleted")]

    conflicts = []
    for c in todo:
        target = repo / c.path
        if target.is_symlink():
            conflicts.append(f"{c.path}: is a symlink in the real repo")
            continue
        if c.kind == "added":
            if target.exists():
                conflicts.append(f"{c.path}: now exists in the real repo")
        elif not target.exists():
            conflicts.append(f"{c.path}: was removed from the real repo")
        elif _sha(target) != manifest.get(c.path):
            conflicts.append(f"{c.path}: changed in the real repo since the task started")
    if conflicts and not force:
        raise Conflict("\n".join(conflicts))

    for c in todo:
        target = repo / c.path
        if not target.resolve().is_relative_to(repo):
            raise Conflict(f"{c.path}: resolves outside the repo")
        if c.kind == "deleted":
            target.unlink(missing_ok=True)
        else:
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(task_dir / "out" / c.path, target)
    (task_dir / "applied").write_text("\n".join(f"{c.kind} {c.path}" for c in todo) + "\n")
    return todo
