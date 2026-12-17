import json
import os
import shutil
import subprocess

import pytest

from vmleash import workspace


@pytest.fixture
def repo(tmp_path):
    r = tmp_path / "repo"
    r.mkdir()
    (r / "README.md").write_text("# demo\n")
    (r / "src").mkdir()
    (r / "src" / "app.py").write_text("print('hi')\n")
    (r / "notes.bin").write_bytes(b"\x00\x01\x02")
    return r


def make_task(repo, tmp_path):
    t = tmp_path / "task"
    t.mkdir()
    workspace.snapshot(repo, t)
    shutil.copytree(t / "in", t / "out")
    return t


def test_snapshot_copies_and_hashes(repo, tmp_path):
    t = make_task(repo, tmp_path)
    meta = json.loads((t / "manifest.json").read_text())
    assert set(meta["files"]) == {"README.md", "src/app.py", "notes.bin"}
    assert (t / "in" / "src" / "app.py").read_text() == "print('hi')\n"


def test_snapshot_uses_git_view_when_repo(repo, tmp_path):
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    (repo / ".gitignore").write_text("secret.env\n")
    (repo / "secret.env").write_text("TOKEN=x\n")
    names = workspace.list_files(repo)
    assert "secret.env" not in names
    assert ".gitignore" in names and not any(n.startswith(".git/") for n in names)


def test_snapshot_skips_symlinks(repo, tmp_path):
    os.symlink("/etc/passwd", repo / "link")
    assert "link" not in workspace.list_files(repo)


def test_changes_kinds(repo, tmp_path):
    t = make_task(repo, tmp_path)
    (t / "out" / "README.md").write_text("# demo\nmore\n")
    (t / "out" / "src" / "app.py").unlink()
    (t / "out" / "NEW.md").write_text("new\n")
    got = {(c.path, c.kind) for c in workspace.changes(t)}
    assert got == {("README.md", "modified"), ("src/app.py", "deleted"), ("NEW.md", "added")}


def test_symlink_in_output_is_refused(repo, tmp_path):
    t = make_task(repo, tmp_path)
    os.symlink("/Users/someone/.ssh/id_ed25519", t / "out" / "leak")
    c = [c for c in workspace.changes(t) if c.path == "leak"][0]
    assert c.kind == "refused" and "symlink" in c.note


def test_symlinked_dir_in_output_is_refused(repo, tmp_path):
    t = make_task(repo, tmp_path)
    os.symlink("/etc", t / "out" / "etcdir")
    assert ("etcdir", "refused") in {(c.path, c.kind) for c in workspace.changes(t)}


def test_unified_diff_text_and_binary(repo, tmp_path):
    t = make_task(repo, tmp_path)
    (t / "out" / "README.md").write_text("# demo\nmore\n")
    (t / "out" / "notes.bin").write_bytes(b"\x00\xff")
    ch = {c.path: c for c in workspace.changes(t)}
    assert "+more" in workspace.unified_diff(t, ch["README.md"])
    assert workspace.unified_diff(t, ch["notes.bin"]).startswith("Binary file")


def test_apply_writes_changes(repo, tmp_path):
    t = make_task(repo, tmp_path)
    (t / "out" / "README.md").write_text("changed\n")
    (t / "out" / "NEW.md").write_text("new\n")
    (t / "out" / "src" / "app.py").unlink()
    done = workspace.apply(t)
    assert len(done) == 3
    assert (repo / "README.md").read_text() == "changed\n"
    assert (repo / "NEW.md").exists() and not (repo / "src" / "app.py").exists()
    assert (t / "applied").exists()


def test_apply_refuses_when_real_repo_changed(repo, tmp_path):
    t = make_task(repo, tmp_path)
    (t / "out" / "README.md").write_text("from task\n")
    (repo / "README.md").write_text("edited by me meanwhile\n")
    with pytest.raises(workspace.Conflict, match="changed in the real repo"):
        workspace.apply(t)
    assert (repo / "README.md").read_text() == "edited by me meanwhile\n"
    workspace.apply(t, force=True)
    assert (repo / "README.md").read_text() == "from task\n"


def test_apply_refuses_added_file_that_now_exists(repo, tmp_path):
    t = make_task(repo, tmp_path)
    (t / "out" / "NEW.md").write_text("task\n")
    (repo / "NEW.md").write_text("mine\n")
    with pytest.raises(workspace.Conflict, match="now exists"):
        workspace.apply(t)


def test_apply_never_follows_symlink_in_real_repo(repo, tmp_path):
    t = make_task(repo, tmp_path)
    (t / "out" / "README.md").write_text("from task\n")
    outside = tmp_path / "outside.txt"
    outside.write_text("keep\n")
    (repo / "README.md").unlink()
    os.symlink(outside, repo / "README.md")
    with pytest.raises(workspace.Conflict):
        workspace.apply(t, force=False)
    assert outside.read_text() == "keep\n"


def test_refused_changes_are_not_applied(repo, tmp_path):
    t = make_task(repo, tmp_path)
    os.symlink("/etc/passwd", t / "out" / "leak")
    workspace.apply(t)
    assert not (repo / "leak").exists()
