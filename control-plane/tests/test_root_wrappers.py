"""The sudo-able wrapper scripts under deploy/ run as root, so their
argument and path handling is a security boundary. These tests run copies of
the scripts unprivileged, with their hard-coded paths and the one trust-anchor
uid rewritten to point at a temp tree (and `systemctl` / `fail2ban-client`
replaced by shims that record they were called), so the validation logic that
guards root is exercised for real without needing root.

What they cannot show is root's own file ownership: the positive "installs
the unit" case runs with TRUSTED_UID rewritten to the test user.
"""

import gzip
import io
import os
import re
import stat
import subprocess
import tarfile
from pathlib import Path

import pytest

DEPLOY = Path(__file__).resolve().parent.parent / "deploy"


def _script_copy(name: str, tmp_path: Path, substitutions: dict[str, str]) -> Path:
    text = (DEPLOY / name).read_text()
    for old, new in substitutions.items():
        assert old in text, f"{name} no longer contains {old!r}; update the test"
        text = text.replace(old, new)
    path = tmp_path / name
    path.write_text(text)
    path.chmod(0o755)
    return path


def _shims(tmp_path: Path, *names: str) -> dict[str, str]:
    """PATH with recording stand-ins for the named commands."""
    shim_dir = tmp_path / "shims"
    shim_dir.mkdir(exist_ok=True)
    for name in names:
        shim = shim_dir / name
        shim.write_text(f'#!/bin/sh\necho "{name} $*" >> "{tmp_path}/calls.log"\n')
        shim.chmod(0o755)
    return {"PATH": f"{shim_dir}:{os.environ['PATH']}"}


def _calls(tmp_path: Path) -> list[str]:
    log = tmp_path / "calls.log"
    return log.read_text().splitlines() if log.exists() else []


# ---------------------------------------------------------------- vhsp-mcp-toggle

class TestMcpToggle:
    UID = str(os.getuid())

    def _setup(self, tmp_path, unit_text="[Service]\nUser=vhsp\n"):
        share = tmp_path / "share"
        share.mkdir()
        unit = share / "vhsp-mcp.service"
        unit.write_text(unit_text)
        dest = tmp_path / "installed.service"
        script = _script_copy("vhsp-mcp-toggle", tmp_path, {
            'UNIT_SRC="/usr/local/share/vhsp/vhsp-mcp.service"': f'UNIT_SRC="{unit}"',
            'UNIT_DEST="/etc/systemd/system/vhsp-mcp.service"': f'UNIT_DEST="{dest}"',
            "TRUSTED_UID=0": f"TRUSTED_UID={self.UID}",
        })
        return script, share, unit, dest

    def _run(self, tmp_path, script, *args):
        return subprocess.run([str(script), *args], capture_output=True, text=True,
                              env={**_shims(tmp_path, "systemctl")})

    def test_the_unit_source_is_not_under_a_user_home(self):
        """The regression itself: the source must not be a path the
        control-plane user can write."""
        text = (DEPLOY / "vhsp-mcp-toggle").read_text()
        src = re.search(r'^UNIT_SRC="([^"]+)"', text, re.M).group(1)
        assert src.startswith("/usr/local/share/"), src
        assert "__VHSP_HOME__" not in src and "/home/" not in src and "rendered" not in src

    def test_the_trust_anchor_is_root_in_the_committed_script(self):
        assert re.search(r"^TRUSTED_UID=0$", (DEPLOY / "vhsp-mcp-toggle").read_text(), re.M)

    def test_installs_a_trusted_unit(self, tmp_path):
        script, share, unit, dest = self._setup(tmp_path)
        unit.chmod(0o644)
        share.chmod(0o755)
        r = self._run(tmp_path, script, "enable")
        assert r.returncode == 0, r.stderr
        assert dest.read_text() == unit.read_text()
        assert any("enable --now vhsp-mcp.service" in c for c in _calls(tmp_path))

    @pytest.mark.parametrize("what,mutate", [
        ("group-writable unit", lambda share, unit: unit.chmod(0o664)),
        ("world-writable unit", lambda share, unit: unit.chmod(0o666)),
        ("group-writable directory", lambda share, unit: share.chmod(0o775)),
        ("world-writable directory", lambda share, unit: share.chmod(0o777)),
    ])
    def test_refuses_a_source_others_could_have_written(self, tmp_path, what, mutate):
        script, share, unit, dest = self._setup(tmp_path)
        unit.chmod(0o644)
        share.chmod(0o755)
        mutate(share, unit)
        r = self._run(tmp_path, script, "enable")
        assert r.returncode != 0, what
        assert "refusing" in r.stderr
        assert not dest.exists(), "nothing may be installed from an untrusted source"
        assert _calls(tmp_path) == [], "systemctl must not run"

    def test_refuses_a_unit_owned_by_someone_else(self, tmp_path):
        """TRUSTED_UID is rewritten to a uid that is not ours, which is what
        a unit written by the control-plane user looks like to the real
        script (TRUSTED_UID=0)."""
        script, share, unit, dest = self._setup(tmp_path)
        unit.chmod(0o644)
        share.chmod(0o755)
        script.write_text(script.read_text().replace(f"TRUSTED_UID={self.UID}",
                                                     f"TRUSTED_UID={int(self.UID) + 1}"))
        r = self._run(tmp_path, script, "enable")
        assert r.returncode != 0 and "refusing" in r.stderr
        assert not dest.exists() and _calls(tmp_path) == []

    def test_refuses_a_symlinked_unit(self, tmp_path):
        script, share, unit, dest = self._setup(tmp_path)
        real = tmp_path / "elsewhere.service"
        real.write_text("[Service]\nUser=root\n")
        unit.unlink()
        unit.symlink_to(real)
        share.chmod(0o755)
        r = self._run(tmp_path, script, "enable")
        assert r.returncode != 0
        assert not dest.exists() and _calls(tmp_path) == []

    def test_refuses_a_missing_unit(self, tmp_path):
        script, share, unit, dest = self._setup(tmp_path)
        unit.unlink()
        r = self._run(tmp_path, script, "enable")
        assert r.returncode != 0 and "not found" in r.stderr

    def test_refuses_unrendered_placeholders(self, tmp_path):
        script, share, unit, dest = self._setup(tmp_path, "User=__VHSP_USER__\n")
        unit.chmod(0o644)
        share.chmod(0o755)
        r = self._run(tmp_path, script, "enable")
        assert r.returncode != 0 and "placeholders" in r.stderr
        assert not dest.exists()

    def test_disable_and_bad_actions(self, tmp_path):
        script, *_ = self._setup(tmp_path)
        assert self._run(tmp_path, script, "disable").returncode == 0
        assert any("disable --now" in c for c in _calls(tmp_path))
        assert self._run(tmp_path, script, "frobnicate").returncode != 0


# ---------------------------------------------------------------- vhsp-backup-tar

class TestBackupTar:
    @pytest.fixture
    def tree(self, tmp_path):
        tenants = tmp_path / "tenants"
        src = tenants / "acme-com" / "webroot"
        src.mkdir(parents=True)
        (src / "index.html").write_text("hello")
        script = _script_copy("vhsp-backup-tar", tmp_path, {
            'TENANTS_DIR="/srv/vhsp/tenants"': f'TENANTS_DIR="{tenants}"',
        })
        return script

    def _run(self, script, *args, stdout=subprocess.PIPE):
        return subprocess.run([str(script), *args], stdout=stdout, stderr=subprocess.PIPE)

    def test_streams_a_valid_archive_to_stdout(self, tree):
        r = self._run(tree, "acme-com", "webroot")
        assert r.returncode == 0, r.stderr
        with tarfile.open(fileobj=io.BytesIO(r.stdout), mode="r:gz") as tf:
            assert any(m.name.endswith("index.html") for m in tf.getmembers())

    def test_takes_no_destination_path(self, tree, tmp_path):
        """The regression itself: a third argument used to be a file root
        would write. It must now be refused outright, and nothing written."""
        target = tmp_path / "must-not-exist"
        r = self._run(tree, "acme-com", "webroot", str(target))
        assert r.returncode != 0 and b"usage" in r.stderr
        assert not target.exists()

    def test_no_script_path_ever_writes_a_file_itself(self):
        code = "\n".join(l for l in (DEPLOY / "vhsp-backup-tar").read_text().splitlines()
                         if not l.lstrip().startswith("#"))
        assert re.search(r"\btar -[a-z]*f -\s", code), "tar must write to stdout"
        assert "dest_file" not in code and "realpath" not in code

    @pytest.mark.parametrize("slug,purpose", [
        ("../etc", "webroot"), ("acme-com", "../../etc"), ("ACME", "webroot"),
        ("acme-com", "db"), ("acme com", "webroot"), ("", "webroot"), ("acme-com", ""),
    ])
    def test_rejects_bad_slug_or_purpose(self, tree, slug, purpose):
        assert self._run(tree, slug, purpose).returncode != 0

    def test_refuses_a_terminal(self, tree):
        pty = pytest.importorskip("pty")
        master, slave = pty.openpty()
        try:
            r = subprocess.run([str(tree), "acme-com", "webroot"], stdout=slave, stderr=subprocess.PIPE)
        finally:
            os.close(master)
            os.close(slave)
        assert r.returncode != 0 and b"terminal" in r.stderr


def test_tar_directory_refuses_to_follow_a_symlink_at_the_destination(tmp_path, monkeypatch):
    """The Python half of the same fix: the destination is opened by this
    (unprivileged) process with O_NOFOLLOW, so a planted symlink is an error,
    never a write through to wherever it points."""
    from vhsp_ctl import backup

    victim = tmp_path / "victim"
    victim.write_text("precious")
    dest = tmp_path / "work" / "webroot.tar.gz"
    dest.parent.mkdir()
    dest.symlink_to(victim)

    monkeypatch.setattr(backup.provisioner, "_split_tenant_host_path", lambda p: ("acme-com", "webroot"))
    ran = []
    monkeypatch.setattr(backup.subprocess, "run", lambda *a, **k: ran.append(a) or None)
    with pytest.raises(OSError):
        backup._tar_directory(Path("/srv/vhsp/tenants/acme-com/webroot"), dest)
    assert victim.read_text() == "precious"
    assert ran == [], "the privileged helper must not even be started"


def test_tar_directory_passes_a_stdout_file_and_no_path(tmp_path, monkeypatch):
    from vhsp_ctl import backup

    dest = tmp_path / "webroot.tar.gz"
    monkeypatch.setattr(backup.provisioner, "_split_tenant_host_path", lambda p: ("acme-com", "webroot"))
    seen = {}

    def fake_run(args, stdout=None, stderr=None, **kw):
        seen["args"] = args
        stdout.write(b"ARCHIVE")
        return subprocess.CompletedProcess(args, 0, b"", b"")

    monkeypatch.setattr(backup.subprocess, "run", fake_run)
    backup._tar_directory(Path("/srv/vhsp/tenants/acme-com/webroot"), dest)
    assert seen["args"] == ["sudo", "/usr/local/sbin/vhsp-backup-tar", "acme-com", "webroot"]
    assert dest.read_bytes() == b"ARCHIVE"
    assert stat.S_IMODE(dest.stat().st_mode) == 0o600


# ---------------------------------------------------------------- vhsp-fail2ban-tenant-jail

@pytest.mark.parametrize("port", ["0", "65536", "99999", "123456", "99999999999999999999", "22a", "-1", "", "0x16", " 22"])
def test_jail_wrapper_rejects_an_invalid_port_before_touching_anything(tmp_path, port):
    jail_dir = tmp_path / "jail.d"
    jail_dir.mkdir()
    script = _script_copy("vhsp-fail2ban-tenant-jail", tmp_path, {
        'TENANTS_DIR="/srv/vhsp/tenants"': f'TENANTS_DIR="{tmp_path}/tenants"',
        'JAIL_DIR="/etc/fail2ban/jail.d"': f'JAIL_DIR="{jail_dir}"',
    })
    r = subprocess.run([str(script), "acme-com", port, "install"], capture_output=True, text=True,
                       env={**_shims(tmp_path, "fail2ban-client")})
    assert r.returncode != 0, port
    assert list(jail_dir.iterdir()) == [], "no jail file may be written for a bad port"
    assert not (tmp_path / "tenants").exists()
    assert _calls(tmp_path) == []


@pytest.mark.parametrize("port", ["1", "22", "2222", "65535"])
def test_jail_wrapper_accepts_a_valid_port(tmp_path, port):
    jail_dir = tmp_path / "jail.d"
    jail_dir.mkdir()
    script = _script_copy("vhsp-fail2ban-tenant-jail", tmp_path, {
        'TENANTS_DIR="/srv/vhsp/tenants"': f'TENANTS_DIR="{tmp_path}/tenants"',
        'JAIL_DIR="/etc/fail2ban/jail.d"': f'JAIL_DIR="{jail_dir}"',
    })
    r = subprocess.run([str(script), "acme-com", port, "install"], capture_output=True, text=True,
                       env={**_shims(tmp_path, "fail2ban-client")})
    assert r.returncode == 0, r.stderr
    assert f"port = {port}" in (jail_dir / "vhsp-sftp-acme-com.conf").read_text()
