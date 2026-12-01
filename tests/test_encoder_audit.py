"""Regression tests for the encoder audit findings ENC-1 .. ENC-26 (Nov 2026).

Each test names the finding it covers and was written to FAIL on the code before the fix."""

import base64
import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path

import pytest
from test_encoder import ROOT, a, dir_link, windows_dacl
from test_transform import PHP, needs_php

ENCODER = str(ROOT / "encoder" / "envelock.py")
windows_only = pytest.mark.skipif(os.name != "nt", reason="Windows ACL behaviour")
posix_only = pytest.mark.skipif(os.name == "nt", reason="POSIX permission behaviour")


@pytest.fixture
def material():
    owner = a.make_owner()
    recipient = a.make_recipient("audit")
    return owner, recipient, a.make_identity(recipient, owner)


def run_cli(*argv, env=None):
    return subprocess.run([sys.executable, ENCODER, *map(str, argv)], capture_output=True, text=True,
                          stdin=subprocess.DEVNULL, env=env)


def keyfiles(tmp_path, material):
    owner, recipient, _ = material
    (tmp_path / "owner.json").write_text(json.dumps(owner), encoding="utf-8")
    (tmp_path / "rcpt.json").write_text(json.dumps(recipient), encoding="utf-8")
    (tmp_path / "rcpt.pub.json").write_text(json.dumps(a.recipient_public(recipient)), encoding="utf-8")
    return tmp_path / "owner.json", tmp_path / "rcpt.json", tmp_path / "rcpt.pub.json"


def source_tree(tmp_path, files):
    src = tmp_path / "src"
    for name, data in files.items():
        (src / name).parent.mkdir(parents=True, exist_ok=True)
        (src / name).write_bytes(data)
    return src


def pack(material, src, out, **options):
    return a.pack_tree(src, out, [a.recipient_public(material[1])], material[0], str(uuid.uuid4()),
                       **options)


# --- ENC-1: server-install on Windows ---------------------------------------------------------------

@windows_only
def test_enc1_server_install_windows_protected_at_creation(tmp_path):
    """The identity is created with a protected ACL (no inherited entries), read-only, and the
    command succeeds. Before: created with the folder's inherited ACL, the POSIX 0o077 mode check
    always tripped and the cleanup unlink failed on the read-only file (WinError 5)."""
    out = tmp_path / "etc" / "identity.bin"
    a.server_install(b"SECRET-IDENTITY", out)
    assert out.read_bytes() == b"SECRET-IDENTITY"
    sid = a._current_user_sid_string()
    assert windows_dacl(out) == f"D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;{sid})"
    assert os.stat(out).st_file_attributes & stat.FILE_ATTRIBUTE_READONLY
    a._unlink_secret(out)                       # clears read-only first
    assert not out.exists()


@windows_only
def test_enc1_server_install_windows_failure_removes_readonly_file(tmp_path, monkeypatch):
    """A failed verification must remove the half-installed, read-only identity."""
    monkeypatch.setattr(a, "_windows_dacl_problem", lambda handle, allowed: "simulated exposure")
    out = tmp_path / "identity.bin"
    with pytest.raises(ValueError, match="simulated exposure"):
        a.server_install(b"SECRET", out)
    assert not out.exists()


@windows_only
def test_enc1_server_install_owner_user_on_windows_is_a_clean_error(tmp_path, material):
    owner, recipient, _ = keyfiles(tmp_path, material)
    result = run_cli("server-install", "--recipient", recipient, "--owner", owner,
                     "--out", tmp_path / "id.bin", "--owner-user", "someone")
    assert result.returncode == 1, result.stderr
    assert "POSIX" in result.stderr and "Traceback" not in result.stderr
    assert not (tmp_path / "id.bin").exists()


@windows_only
def test_enc1_server_install_cli_windows(tmp_path, material):
    owner, recipient, _ = keyfiles(tmp_path, material)
    result = run_cli("server-install", "--recipient", recipient, "--owner", owner,
                     "--out", tmp_path / "id.bin")
    assert result.returncode == 0, result.stderr
    assert "protected access list" in result.stdout
    a._unlink_secret(tmp_path / "id.bin")


# --- ENC-2: no path-based chown/chmod after the descriptor is closed (POSIX) --------------------

@posix_only
def test_enc2_server_install_never_chowns_or_chmods_by_path(tmp_path, monkeypatch):
    """chown/chmod by PATH after close followed a symlink the target user could swap in. Every step
    must use the open descriptor (fchown/fchmod/fstat)."""
    def refuse(*args, **kwargs):
        raise AssertionError(f"path-based call {args!r}")
    monkeypatch.setattr(a.os, "chown", refuse)
    monkeypatch.setattr(a.os, "chmod", refuse)
    out = tmp_path / "identity.bin"
    a.server_install(b"SECRET", out, owner_uid=os.geteuid(), owner_gid=os.getegid())
    assert stat.S_IMODE(os.stat(out).st_mode) == 0o400


@posix_only
def test_enc2_write_public_never_chmods_by_path(tmp_path, monkeypatch):
    target = tmp_path / "licence.bin"                 # parent exists: no chmod of a created parent
    monkeypatch.setattr(a.os, "chmod", lambda *args, **kwargs: (_ for _ in ()).throw(
        AssertionError(f"path-based chmod {args!r}")))
    a.write_public(target, b"LICENCE")
    assert stat.S_IMODE(os.stat(target).st_mode) == 0o644


# --- ENC-3: a bare program name is resolved through PATH only ------------------------------------

def _plant_fake_php(folder: Path) -> None:
    folder.mkdir(parents=True, exist_ok=True)
    if os.name == "nt":
        # Any real executable will do; if it ran instead of PHP the transform would fail.
        shutil.copy(Path(os.environ["SystemRoot"]) / "System32" / "whoami.exe", folder / "php.exe")
    else:
        (folder / "php").write_text("#!/bin/sh\necho planted >&2\nexit 7\n")
        (folder / "php").chmod(0o755)


@needs_php
def test_enc3_planted_php_in_current_folder_never_runs(tmp_path, monkeypatch):
    """A php(.exe) planted in the current folder (the project being packed) must not run: before,
    CreateProcess searched the current folder before PATH (and on POSIX an empty PATH entry meant
    the current folder), and the planted program received the plaintext sources."""
    planted = tmp_path / "project"
    _plant_fake_php(planted)
    monkeypatch.chdir(planted)
    php_dir = os.path.dirname(PHP)
    monkeypatch.setenv("PATH", php_dir if os.name == "nt" else os.pathsep + php_dir)
    monkeypatch.setattr(a, "_PROGRAM_CACHE", {})
    out, _ = a.transform_sources({"x.php": b"<?php\n// comment\necho 1;\n"}, "php", strip=True)
    assert b"comment" not in out["x.php"]
    assert os.path.normcase(a.resolve_program("php")).startswith(os.path.normcase(php_dir))


def test_enc3_resolve_program_skips_current_and_relative_path_entries(tmp_path, monkeypatch):
    _plant_fake_php(tmp_path / "cwd")
    monkeypatch.chdir(tmp_path / "cwd")
    monkeypatch.setattr(a, "_PROGRAM_CACHE", {})
    monkeypatch.setenv("PATH", os.pathsep.join(["", ".", "relative", str(tmp_path / "empty")]))
    with pytest.raises(ValueError, match="not found in the PATH folders"):
        a.resolve_program("php")
    with pytest.raises(ValueError, match="need a php CLI"):
        a.transform_sources({"x.php": b"<?php echo 1;"}, "php", strip=True)
    # A name with a folder part is the operator's explicit choice, made absolute.
    explicit = os.path.join("tools", "php")
    assert a.resolve_program(explicit) == os.path.abspath(explicit)
    # Found in a real PATH folder; on Windows only php.exe, never a php.bat (cmd.exe re-parsing).
    good = tmp_path / "bin"
    _plant_fake_php(good)
    if os.name == "nt":
        (good / "php.exe").rename(good / "php.bat")
        monkeypatch.setenv("PATH", str(good))
        with pytest.raises(ValueError, match="not found"):
            a.resolve_program("php")
        (good / "php.bat").rename(good / "php.exe")
    monkeypatch.setenv("PATH", os.pathsep.join(["", str(good)]))
    found = a.resolve_program("php")
    assert os.path.dirname(found) == str(good) and os.path.isabs(found)


# --- ENC-4: Windows secrets are created already restricted ------------------------------------------

@windows_only
def test_enc4_secret_is_never_created_with_an_inherited_acl(tmp_path, monkeypatch):
    """Before: os.open created the file with the folder's ACL and the ACL was restricted AFTER, so a
    handle opened in between kept its access. Now the protected ACL is in the CreateFileW call: the
    file never exists without it."""
    real_open, real_create = os.open, a._windows_create_new
    seen = []

    def no_create_open(path, flags, *args, **kwargs):
        if flags & os.O_CREAT and str(path).startswith(str(tmp_path)):
            raise AssertionError(f"secret created through os.open (inherited ACL): {path}")
        return real_open(path, flags, *args, **kwargs)

    def create_and_look(path, sddl, *args, **kwargs):
        fd = real_create(path, sddl, *args, **kwargs)
        seen.append(windows_dacl(path))            # the ACL at the very first moment, still empty
        return fd

    monkeypatch.setattr(a.os, "open", no_create_open)
    monkeypatch.setattr(a, "_windows_create_new", create_and_look)
    a.save_json(tmp_path / "owner.json", a.make_owner())
    sid = a._current_user_sid_string()
    assert seen == [f"D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;{sid})"]
    assert windows_dacl(tmp_path / "owner.json") == seen[0]


# --- ENC-5: bytecode staging sources -----------------------------------------------------------------

def test_enc5_bytecode_refuses_to_write_through_a_link_under_the_deploy_root(tmp_path, monkeypatch):
    """A folder under the deploy root that is a junction/symlink would receive the plaintext
    sources wherever it points."""
    deploy, outside = tmp_path / "deploy", tmp_path / "outside"
    deploy.mkdir()
    outside.mkdir()
    dir_link(deploy / "sub", outside)
    monkeypatch.setattr(a, "_run_php", lambda *args, **kwargs: {})
    with pytest.raises(ValueError, match="link, junction"):
        a._bytecode_pass({"sub/a.php": b"<?php echo 'plaintext';"}, deploy, "php")
    assert list(outside.iterdir()) == []                 # nothing written through the link


# --- ENC-6: identity updates keep the replaced file's explicit ACL -----------------------------------

@windows_only
def test_enc6_write_store_keeps_explicit_aces_and_adds_no_operator(tmp_path):
    identity = tmp_path / "id.bin"
    owner = a.make_owner()
    a.secret_write(identity, a.add_recipient_to_store(None, a.make_recipient("r"), owner))
    me = a._current_user_sid_string()
    subprocess.run(["icacls", str(identity), "/inheritance:r", "/grant:r", "*S-1-5-18:F",
                    "/grant:r", "*S-1-5-32-544:F", "/grant:r", "*S-1-5-19:R", "/grant:r", f"*{me}:R"],
                   check=True, capture_output=True)
    before = windows_dacl(identity)
    data = a.set_developer(a.bounded_read(identity, a.IDENTITY_MAX_FILE),
                           a.developer_public(a.make_owner()))
    a.write_store(identity, data)
    assert windows_dacl(identity) == before              # LOCAL SERVICE kept, no operator FA added
    assert "(A;;FR;;;LS)" in before
    assert a.bounded_read(identity, a.IDENTITY_MAX_FILE) == data
    assert list(tmp_path.glob("*.tmp-*")) == []


# --- ENC-7: --vault-strings with member renaming -----------------------------------------------------

MEMBERS_BY_NAME = b'''<?php
class Report {
    private $label = 'L';
    private function helper(): string { return 'H'; }
    private function inner(): string { return 'I'; }
    public function run(): string {
        $cb = [$this, 'helper'];
        $seen = property_exists($this, 'label') ? $this->label : 'none';
        return $cb() . '|' . $seen . '|' . $this->inner();
    }
}
echo (new Report)->run();
'''


def _vaulted_plaintext(plain: bytes) -> tuple[list[bytes], bytes]:
    """Split the unencrypted vault layout (_vault_plaintext) into (table, source)."""
    size = int.from_bytes(plain[:4], "big")
    body, source = plain[4:4 + size], plain[4 + size:]
    count, off, table = int.from_bytes(body[:4], "big"), 4, []
    for _ in range(count):
        n = int.from_bytes(body[off:off + 4], "big")
        table.append(body[off + 4:off + 4 + n])
        off += 4 + n
    return table, source


@needs_php
def test_enc7_vault_with_obfuscated_members_keeps_behaviour(tmp_path, material, monkeypatch):
    """The renamers ran AFTER the vault, saw \\__envelock_lit(n) instead of 'helper'/'label', renamed
    members still used by name and broke the program. They must see the original literals."""
    monkeypatch.setattr(a, "_vault_plaintext_encrypted",
                        lambda table, source, key: a._vault_plaintext(table, source))
    src = source_tree(tmp_path, {"app.php": MEMBERS_BY_NAME})
    pack(material, src, tmp_path / "out", php=PHP, vault_strings=True, obfuscate_methods=True,
         obfuscate_properties=True)
    plain = a.open_protected((tmp_path / "out" / "app.php").read_bytes(), material[2])
    table, source = _vaulted_plaintext(plain)
    assert b"function inner" not in source               # renaming still happens where safe
    (tmp_path / "vaulted.php").write_bytes(source)
    boot = tmp_path / "boot.php"
    boot.write_bytes(b"<?php function __envelock_lit($i){ static $t=["
                     + b",".join(b'"' + base64.b64encode(s) + b'"' for s in table)
                     + b"]; return base64_decode($t[$i]); }\nrequire __DIR__ . '/vaulted.php';\n")
    run = subprocess.run([PHP, "-n", str(boot)], capture_output=True, text=True, timeout=60)
    assert (run.returncode, run.stdout) == (0, "H|L|I"), run.stdout + run.stderr


# --- ENC-8: verify reports linked folders and fails on unreadable ones -------------------------------

def _signed_manifest(pkg: Path, owner: dict) -> None:
    files = {"index.php": hashlib.sha256((pkg / "index.php").read_bytes()).hexdigest()}
    body = {"kind": "envelock-manifest", "project_id": str(uuid.uuid4()),
            "release_id": str(uuid.uuid4()), "serial": 1, "files": files}
    signer = a.Ed25519PrivateKey.from_private_bytes(bytes.fromhex(owner["signing_private"]))
    body["signature"] = signer.sign(a.manifest_signed_bytes(body)).hex()
    (pkg / "envelock-manifest").write_text(json.dumps(body))


def test_enc8_verify_reports_a_linked_folder_as_added(tmp_path):
    owner = a.make_owner()
    pkg, elsewhere = tmp_path / "pkg", tmp_path / "elsewhere"
    pkg.mkdir()
    elsewhere.mkdir()                                     # empty: walking into it reports nothing
    (pkg / "index.php").write_text("<?php echo 1;")
    _signed_manifest(pkg, owner)
    assert a.verify_package(pkg, owner["signing_public"])["ok"] is True
    dir_link(pkg / "plugins", elsewhere)
    report = a.verify_package(pkg, owner["signing_public"])
    assert report["ok"] is False and "plugins" in report["added"], report


def test_enc8_verify_fails_on_an_unreadable_folder(tmp_path):
    owner = a.make_owner()
    pkg = tmp_path / "pkg"
    (pkg / "hidden").mkdir(parents=True)
    (pkg / "index.php").write_text("<?php echo 1;")
    (pkg / "hidden" / "added.php").write_text("<?php echo 2;")
    _signed_manifest(pkg, owner)
    if os.name == "nt":
        sid = a._current_user_sid_string()
        subprocess.run(["icacls", str(pkg / "hidden"), "/deny", f"*{sid}:(RD)"], check=True,
                       capture_output=True)
        undo = ["icacls", str(pkg / "hidden"), "/remove:d", f"*{sid}"]
    else:
        if os.geteuid() == 0:
            pytest.skip("root reads any folder")
        (pkg / "hidden").chmod(0)
        undo = None
    try:
        with pytest.raises(ValueError, match="cannot read"):
            a.verify_package(pkg, owner["signing_public"])
    finally:
        if undo:
            subprocess.run(undo, check=True, capture_output=True)
        else:
            (pkg / "hidden").chmod(0o755)


# --- ENC-9: the default serial is documented as nanoseconds ------------------------------------------

def test_enc9_serial_help_says_nanoseconds():
    result = run_cli("pack", "--help")
    assert result.returncode == 0
    assert "NANOSECONDS" in " ".join(result.stdout.split())


# --- ENC-10: --exclude/--asset patterns ----------------------------------------------------------------

@pytest.mark.parametrize("pattern", ["lib\\*", "lib\\secret.php"] + (["LIB/*"] if os.name == "nt" else []))
def test_enc10_exclude_patterns_with_backslashes_and_case(tmp_path, material, pattern):
    src = source_tree(tmp_path, {"main.php": b"<?php echo 1;", "lib/secret.php": b"<?php echo 2;"})
    info = pack(material, src, tmp_path / "out", exclude=[pattern])
    assert info["protected_files"] == 1
    assert not (tmp_path / "out" / "lib" / "secret.php").exists()


def test_enc10_asset_pattern_with_backslash(tmp_path, material):
    src = source_tree(tmp_path, {"main.php": b"<?php echo 1;", "css/site.css": b"body{}"})
    info = pack(material, src, tmp_path / "out", assets=["css\\*.css"])
    assert info["copied_assets"] == 1 and (tmp_path / "out" / "css" / "site.css").exists()


# --- ENC-11: the recovery key can live in its own file --------------------------------------------

def test_enc11_split_recovery_and_promote_from_the_separate_file():
    owner = a.make_owner(with_recovery=True)
    kept, recovery = a.split_recovery(owner)
    assert "recovery_private" not in kept and kept["recovery_public"] == owner["recovery_public"]
    assert recovery["signing_private"] == owner["recovery_private"]
    assert a.validate_config(kept, "envelock-owner") is kept
    # Servers still trust the recovery key: it stays in the public descriptor and the identity.
    assert a.developer_public(kept)["recovery_public"] == owner["recovery_public"]
    assert a.make_identity(a.make_recipient("r"), kept)["recovery_public"] == owner["recovery_public"]
    with pytest.raises(ValueError, match="--recovery"):
        a.promote_recovery(kept)
    with pytest.raises(ValueError, match="does not hold"):
        a.promote_recovery(kept, a.make_owner())
    promoted = a.promote_recovery(kept, recovery)
    assert promoted["signing_public"] == owner["recovery_public"]
    with pytest.raises(ValueError, match="no recovery private key"):
        a.split_recovery(kept)


def test_enc11_split_recovery_cli(tmp_path):
    owner, rec, promoted = tmp_path / "owner.json", tmp_path / "recovery.json", tmp_path / "o2.json"
    assert run_cli("keygen", "owner", "--out", owner, "--with-recovery", "--no-encrypt").returncode == 0
    before = json.loads(owner.read_text())
    result = run_cli("owner", "split-recovery", "--owner", owner, "--out", rec, "--no-encrypt")
    assert result.returncode == 0, result.stderr
    after = json.loads(owner.read_text())
    assert "recovery_private" not in after and after["recovery_public"] == before["recovery_public"]
    assert json.loads(rec.read_text())["signing_private"] == before["recovery_private"]
    result = run_cli("owner", "promote-recovery", "--owner", owner, "--recovery", rec, "--out",
                     promoted, "--no-encrypt")
    assert result.returncode == 0, result.stderr
    assert json.loads(promoted.read_text())["signing_public"] == before["recovery_public"]


# --- ENC-12: the package root is 0755 under the CLI's umask -------------------------------------------

@posix_only
def test_enc12_package_root_traversable_under_umask_077(tmp_path, material):
    src = source_tree(tmp_path, {"main.php": b"<?php echo 1;"})
    old = os.umask(0o077)
    try:
        pack(material, src, tmp_path / "out")
    finally:
        os.umask(old)
    assert stat.S_IMODE(os.stat(tmp_path / "out").st_mode) == 0o755


# --- ENC-14: small-order Ed25519 keys are never trusted ------------------------------------------------

SMALL_ORDER = [
    "01" + "00" * 31,                                                    # identity
    "ec" + "ff" * 30 + "7f",                                             # order 2 (y = -1)
    "00" * 32,                                                           # order 4 (y = 0)
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",  # order 8
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",  # order 8
    # non-canonical spellings of the same points: sign bit set, y + p
    "01" + "00" * 30 + "80",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
    "ed" + "ff" * 30 + "7f",                                             # p     == 0
    "ee" + "ff" * 30 + "7f",                                             # p + 1 == 1
]


@pytest.mark.parametrize("weak", SMALL_ORDER)
def test_enc14_small_order_signing_keys_refused(weak):
    assert a.ed25519_small_order(bytes.fromhex(weak))
    developer = {"kind": "envelock-developer-public", "format": a.FORMAT_VERSION, "signing_public": weak}
    with pytest.raises(ValueError, match="small-order"):
        a.validate_config(developer, "envelock-developer-public")
    store = a.add_recipient_to_store(None, a.make_recipient("r"), a.make_owner())
    with pytest.raises(ValueError, match="small-order"):
        a.set_developer(store, developer)
    real = a.developer_public(a.make_owner())
    with pytest.raises(ValueError, match="small-order"):
        a.validate_config(dict(real, recovery_public=weak), "envelock-developer-public")
    owner = a.make_owner()
    with pytest.raises(ValueError, match="small-order"):
        a.validate_config(dict(owner, recovery_public=weak), "envelock-owner")
    identity = a.make_identity(a.make_recipient("r"), owner)
    with pytest.raises(ValueError, match="small-order"):
        a.validate_config(dict(identity, signing_public=weak), "envelock-identity")


def test_enc14_real_keys_are_not_small_order():
    for _ in range(20):
        assert not a.ed25519_small_order(bytes.fromhex(a.make_owner()["signing_public"]))


# --- ENC-15: developer credential stores never ship -----------------------------------------------

def test_enc15_credential_dotfiles_are_excluded(tmp_path, material):
    src = source_tree(tmp_path, {
        "main.php": b"<?php echo 1;",
        ".npmrc": b"//registry.npmjs.org/:_authToken=npm_secret\n",
        ".netrc": b"machine example.com login u password p\n",
        ".git-credentials": b"https://user:token@example.com\n",
        ".pgpass": b"localhost:5432:db:user:secret\n",
        ".docker/config.json": b'{"auths": {"r.example": {"auth": "dXNlcjpwYXNz"}}}',
    })
    pack(material, src, tmp_path / "out", assets=["*", ".docker/*"])
    shipped = {p.relative_to(tmp_path / "out").as_posix() for p in (tmp_path / "out").rglob("*")}
    assert not {".npmrc", ".netrc", ".git-credentials", ".pgpass", ".docker"} & shipped, shipped


@pytest.mark.parametrize("name,data", [
    ("npm.cfg", b"//registry.npmjs.org/:_authToken=npm_0123456789\n"),
    ("legacy.cfg", b"_auth=dXNlcjpwYXNz\n"),
    ("registry.json", b'{"auths": {"r.example": {"auth": "dXNlcjpwYXNz"}}}'),
    ("logins.txt", b"machine example.com\n  login u\n  password p\n"),
    ("creds.txt", b"https://user:ghp_token@example.com\n"),
    ("db.txt", b"mysql://app:hunter2@example.com/prod\n"),
])
def test_enc15_renamed_credentials_detected_by_content(tmp_path, material, name, data):
    src = source_tree(tmp_path, {"main.php": b"<?php echo 1;", name: data})
    with pytest.raises(ValueError, match="credential"):
        pack(material, src, tmp_path / "out", assets=[name])


def test_enc15_pgpass_conf_name_refused(tmp_path, material):
    src = source_tree(tmp_path, {"main.php": b"<?php echo 1;", "pgpass.conf": b"h:1:d:u:p\n"})
    with pytest.raises(ValueError, match="private asset"):
        pack(material, src, tmp_path / "out", assets=["*.conf"])


# --- ENC-16: php -l reads the transformed source from STDIN -----------------------------------------

@needs_php
def test_enc16_lint_writes_no_temporary_file(monkeypatch):
    def no_temp(*args, **kwargs):
        raise AssertionError("plaintext written to a temporary file")
    monkeypatch.setattr(tempfile, "NamedTemporaryFile", no_temp)
    monkeypatch.setattr(tempfile, "mkstemp", no_temp)
    assert a._php_lint_error_line(PHP, b"<?php echo 1;\n") is None
    assert a._php_lint_error_line(PHP, b"<?php\n\nfunction f() { return 1 }\n") == 3
    assert a._php_lint_error_line(PHP, b"<?php\nclass A { public $x = \\strlen('ab'); }\n") == 2


@needs_php
def test_lint_reports_the_fatal_line_not_an_earlier_deprecation():
    """Audit 2026-11-29: a compile-time deprecation printed before the real error ("${x}" since PHP
    8.2) was taken for the error's line, and --vault-strings then left good runtime literals in
    clear while hunting the real one."""
    source = b"<?php\n$x = 1; $s = \"${x}\";\nclass A { public $v = \\strlen('ab'); }\n"
    assert a._php_lint_error_line(PHP, source) == 3
    vaulted, lits, _ = a._vault_pass({"x.php": b"<?php\n$y = 1; $s = \"${y}\";\n"
                                                b"$a = 'runtime-secret-one';\n"
                                                b"class G { private string $greeting = 'Hello'; }\n"
                                                b"echo $a, $s, \"\\n\";\n"}, PHP)
    assert b"runtime-secret-one" in lits["x.php"]
    assert b"runtime-secret-one" not in vaulted["x.php"]


# --- ENC-17: demo recipient refused in any spelling ---------------------------------------------------

@pytest.mark.parametrize("spelling", ["upper", "top-bit"])
def test_enc17_demo_recipient_refused_in_any_encoding(tmp_path, material, spelling):
    raw = bytearray.fromhex(a.DEMO_X25519_PUBLIC)
    if spelling == "upper":
        key = a.DEMO_X25519_PUBLIC.upper()
    else:
        raw[31] |= 0x80                                  # bit 255: ignored by X25519
        key = raw.hex()
    recipient = {"kind": "envelock-recipient-public", "format": a.FORMAT_VERSION, "label": "x",
                 "x25519_public": key}
    src = source_tree(tmp_path, {"main.php": b"<?php echo 1;"})
    with pytest.raises(ValueError, match="demo recipient"):
        a.pack_tree(src, tmp_path / "out", [recipient], material[0], str(uuid.uuid4()))


# --- ENC-18: licence domain canonicalised exactly like the loader -----------------------------------

def _loader_domain_hash(name: bytes) -> bytes:
    return hashlib.sha256(b"envelock-domain-1\n" + name).digest()


@pytest.mark.parametrize("given,loader_sees", [
    ("[::1", b"[::1"),                          # unclosed bracket: kept whole (was "[")
    ("[::1]:8443", b"::1"),
    (" \tExample.COM:8080\r\n", b"example.com"),
    ("example.com.", b"example.com."),          # the loader keeps a trailing dot
    ("Bücher.Example", b"xn--bcher-kva.example"),   # IDN -> punycode (what SERVER_NAME holds)
])
def test_enc18_domain_hash_matches_the_loader(given, loader_sees):
    assert a.domain_hash(given) == _loader_domain_hash(loader_sees)


def test_enc18_domain_edge_cases():
    # ASCII-only lowercasing and trimming, like the C side: no Unicode case folding of ASCII text.
    assert a.domain_hash("example.com") != a.domain_hash("example.com.")
    with pytest.raises(ValueError):
        a.domain_hash("   ")
    with pytest.raises(ValueError, match="longer"):
        a.domain_hash("a" * 300)


def test_enc18_bound_licence_warns_about_windows_and_this(tmp_path, material):
    owner, _, _ = keyfiles(tmp_path, material)
    result = run_cli("licence", "issue", "--owner", owner, "--out", tmp_path / "l.bin",
                     "--domain", "app.example.com")
    assert result.returncode == 0, result.stderr
    assert "Windows" in result.stderr and "REFUSE" in result.stderr
    result = run_cli("licence", "issue", "--owner", owner, "--out", tmp_path / "l2.bin", "--domain", "this")
    assert result.returncode == 0, result.stderr
    assert "SERVER_NAME" in result.stderr
    plain = run_cli("licence", "issue", "--owner", owner, "--out", tmp_path / "l3.bin", "--days", "5")
    assert plain.returncode == 0 and "Windows" not in plain.stderr


# --- ENC-19: fingerprints use ALL entries, sorted, with the loader's limits -------------------------

def _fake_net(monkeypatch, machine_id, macs):
    """Fake /sys/class/net with one device-backed interface per MAC, enumerated in reverse order. The
    Linux recipe whatever the test host is (Windows and macOS have recipes of their own)."""
    monkeypatch.setattr(sys, "platform", "linux")
    names = [f"eth{i}" for i in range(len(macs))]
    files = {f"/sys/class/net/{n}/address": m.encode() for n, m in zip(names, macs)}
    files["/etc/machine-id"] = machine_id
    real_listdir, real_exists = os.listdir, os.path.exists
    monkeypatch.setattr(a.os, "listdir", lambda path: list(reversed(names))
                        if path == "/sys/class/net" else real_listdir(path))
    monkeypatch.setattr(a.os.path, "exists", lambda path: str(path).endswith("/device")
                        if str(path).startswith("/sys/class/net/") else real_exists(path))
    monkeypatch.setattr(a, "_read_small", lambda path: files.get(path))


def test_enc19_machine_fingerprint_all_sorted_and_limits(monkeypatch):
    mid = b"0123456789abcdef0123456789abcdef"
    macs = [f"02:00:00:00:{i // 256:02x}:{i % 256:02X}" for i in range(224)]   # A-F uppercase too
    _fake_net(monkeypatch, mid, macs)
    expected = hashlib.sha256(b"envelock-machine-1\n" + mid + b"".join(
        b"\n" + m.lower().encode() for m in sorted(m.lower() for m in macs))).digest()
    assert a.machine_fingerprint() == expected            # 18 + 33 + 224*18 = 4083 < 4096
    _fake_net(monkeypatch, mid, macs + ["02:00:00:00:ff:ff"])
    with pytest.raises(ValueError, match="too many network interfaces/addresses"):
        a.machine_fingerprint()                           # 4101 >= 4096: the loader refuses
    _fake_net(monkeypatch, b"", [f"02:00:00:01:{i // 256:02x}:{i % 256:02x}" for i in range(257)])
    with pytest.raises(ValueError, match="too many network interfaces/addresses"):
        a.machine_fingerprint()                           # more than 256 MACs


def test_enc19_ip_fingerprint_all_sorted_and_limits(monkeypatch):
    ips = [f"10.0.{i // 250}.{i % 250 + 1}" for i in range(40)]
    monkeypatch.setattr(a, "host_ipv4_addresses", lambda: list(reversed(ips)))
    expected = hashlib.sha256(b"envelock-ip-1" + b"".join(
        b"\n" + ip.encode() for ip in sorted(ips))).digest()
    assert a.host_ips_hash() == expected
    wide = [f"255.255.{200 + i // 150}.{100 + i % 150}" for i in range(255)]    # 15 chars each
    assert {len(ip) for ip in wide} == {15} and len(set(wide)) == 255
    monkeypatch.setattr(a, "host_ipv4_addresses", lambda: wide)
    assert len(a.host_ips_hash()) == 32                    # 13 + 255*16 = 4093 < 4096
    monkeypatch.setattr(a, "host_ipv4_addresses", lambda: wide + ["255.255.254.254"])
    with pytest.raises(ValueError, match="too many network interfaces/addresses"):
        a.host_ips_hash()                                  # 4109 >= 4096
    monkeypatch.setattr(a, "host_ipv4_addresses", lambda: [f"10.{i // 250}.0.{i % 250}" for i in range(257)])
    with pytest.raises(ValueError, match="too many network interfaces/addresses"):
        a.host_ips_hash()


# --- ENC-21: the php programs travel on STDIN, not the command line ---------------------------------

@needs_php
def test_enc21_program_not_on_the_command_line(monkeypatch):
    real_run, seen = subprocess.run, []

    def spy(args, **kwargs):
        seen.append((args, kwargs.get("input")))
        return real_run(args, **kwargs)

    monkeypatch.setattr(a.subprocess, "run", spy)
    out, _ = a.transform_sources({"x.php": b"<?php\n$a = 1; // c\necho $a;\n"}, PHP, strip=True,
                                 obfuscate=True)
    assert b"// c" not in out["x.php"]
    args, stdin = seen[0]
    assert sum(len(arg) for arg in args) < 2000, "the program is on the command line"
    assert a.TRANSFORM_PHP.encode() in stdin


# --- ENC-22/26: --virtualize compiler path quoting and memory limit -------------------------------

@needs_php
def test_enc22_virtualize_path_with_dollar_quote_and_accent(tmp_path, monkeypatch):
    folder = tmp_path / "dir $HOME é'q"
    folder.mkdir()
    compiler = folder / "virtualize.php"
    compiler.write_text('<?php\n$in = json_decode(stream_get_contents(STDIN), true);\n'
                        'echo json_encode(["files" => $in["files"], "programs" => '
                        '["memory_limit" => ini_get("memory_limit"), "file" => __FILE__]]);\n',
                        encoding="utf-8")
    monkeypatch.setattr(a, "_virtualize_php_path", lambda: compiler)
    files, programs = a.virtualize_sources({"x.php": b"<?php echo 1;"}, ["f"], PHP)
    assert files == {"x.php": b"<?php echo 1;"}
    assert os.path.normcase(programs["file"]) == os.path.normcase(str(compiler))
    assert programs["memory_limit"] == "-1"               # ENC-26: a build step, no 128M cap


# --- ENC-23: options that used to be ignored --------------------------------------------------------

def test_enc23_bytecode_options_without_bytecode_refused(tmp_path, material):
    src = source_tree(tmp_path, {"main.php": b"<?php echo 1;"})
    for option in ({"deploy_root": tmp_path / "deploy"}, {"bytecode_php": "php"},
                   {"bytecode_loader": "envelock.so"}):
        with pytest.raises(ValueError, match="only apply with --bytecode"):
            pack(material, src, tmp_path / "out", **option)
    assert not (tmp_path / "out").exists()


def test_enc23_cli_refuses_ignored_or_contradictory_options(tmp_path, material):
    owner, recipient, public = keyfiles(tmp_path, material)
    src = source_tree(tmp_path, {"main.php": b"<?php echo 1;"})
    result = run_cli("pack", "--owner", owner, "--recipient", public, "--project", uuid.uuid4(),
                     "--source", src, "--output", tmp_path / "out", "--deploy-root", tmp_path / "d")
    assert result.returncode == 1 and "only apply with --bytecode" in result.stderr
    identity = tmp_path / "id.bin"
    identity.write_bytes(a.add_recipient_to_store(None, material[1], material[0]))
    pack(material, src, tmp_path / "pkg", serial=10)
    result = run_cli("minimum", "set", "--identity", identity, "--package", tmp_path / "pkg",
                     "--serial", "99")
    assert result.returncode == 1 and "--serial goes with --project" in result.stderr
    result = run_cli("licence", "issue", "--owner", owner, "--out", tmp_path / "l.bin",
                     "--expires", "2001-01-01")
    assert result.returncode == 1 and "in the past" in result.stderr
    assert not (tmp_path / "l.bin").exists()


# --- ENC-25: pruned walk, collisions ----------------------------------------------------------------

def test_enc25_excluded_folders_are_never_walked(tmp_path, material, monkeypatch):
    """rglob walked node_modules (and followed the junctions inside) before the filter ran; a looping
    junction there made the walk explode. Excluded folders are pruned now."""
    src = source_tree(tmp_path, {"main.php": b"<?php echo 1;", "node_modules/pkg/x.js": b"x"})
    dir_link(src / "node_modules" / "loop1", src)
    dir_link(src / "node_modules" / "loop2", src)
    real_scandir, scanned = os.scandir, []

    def spy(path="."):
        scanned.append(Path(os.fspath(path)))
        return real_scandir(path)

    monkeypatch.setattr(os, "scandir", spy)
    info = pack(material, src, tmp_path / "out")
    assert info["protected_files"] == 1
    assert not any("node_modules" in p.parts for p in scanned), scanned


def test_enc25_link_loop_outside_excluded_folders_is_refused(tmp_path, material):
    src = source_tree(tmp_path, {"main.php": b"<?php echo 1;"})
    (src / "lib").mkdir()
    dir_link(src / "lib" / "again", src)
    with pytest.raises(ValueError, match="(Link or junction|Symbolic link)"):
        pack(material, src, tmp_path / "out")


def test_enc25_excluded_folder_pattern_prunes_its_content(tmp_path, material):
    src = source_tree(tmp_path, {"main.php": b"<?php echo 1;", "private/x.php": b"<?php echo 2;"})
    info = pack(material, src, tmp_path / "out", exclude=["private"])
    assert info["protected_files"] == 1 and not (tmp_path / "out" / "private").exists()


def test_enc25_file_versus_folder_case_collision(tmp_path, material):
    files = {"main.php": b"<?php echo 1;", "lib/x.php": b"<?php echo 2;"}
    probe = tmp_path / "case-probe"
    probe.write_text("x")
    if (tmp_path / "CASE-PROBE").exists():
        pytest.skip("this file system cannot hold both 'Lib' and 'lib'")
    src = source_tree(tmp_path, files)
    (src / "LIB").write_text("not a folder")
    with pytest.raises(ValueError, match="collision"):
        pack(material, src, tmp_path / "out", assets=["LIB"])


@pytest.mark.parametrize("first,second", [("lib/x.php", "LIB"), ("Lib", "lib/x.php"),
                                          ("a/B/c.php", "a/b"), ("x.php", "X.PHP")])
def test_enc25_file_versus_folder_collision(first, second):
    """pack_tree's check, independent of the file system (this one may not hold both names)."""
    names, folders = set(), set()
    assert not a._claim_portable_name(a.validate_portable_path(Path(first)), names, folders)
    assert a._claim_portable_name(a.validate_portable_path(Path(second)), names, folders)
    names, folders = set(), set()
    assert not a._claim_portable_name(a.validate_portable_path(Path("lib/x.php")), names, folders)
    assert not a._claim_portable_name(a.validate_portable_path(Path("lib/y.php")), names, folders)


# --- Encoder audit 2026-11-17 ------------------------------------------------------------------------

@windows_only
def test_packed_files_inherit_the_destination_permissions_on_windows(tmp_path, material):
    """Since Python 3.12.4, tempfile.mkdtemp gives its folder a PROTECTED owner-only ACL on Windows,
    and pack staged in one: every packed file and folder kept that ACL after the move, so an IIS
    application pool (or any other service account) was denied the package, and granting read on the
    site folder afterwards did not reach them. They must inherit the destination's permissions."""
    src = source_tree(tmp_path, {"index.php": b"<?php echo 1;", "lib/a.php": b"<?php echo 2;"})
    www = tmp_path / "www"
    www.mkdir()
    # The site folder grants read to the local Users group (S-1-5-32-545, "BU"), as one would for a
    # service account; the packed files must carry that entry, inherited.
    granted = subprocess.run(["icacls", str(www), "/grant", "*S-1-5-32-545:(OI)(CI)RX"],
                             capture_output=True, text=True)
    assert granted.returncode == 0, granted.stdout + granted.stderr
    out = www / "app"
    pack(material, src, out, enforce_manifest=True)
    for rel in ("index.php", "lib", "lib/a.php", a.MANIFEST_BIN_NAME):
        sddl = windows_dacl(out / rel)
        flags, aces = a._parse_sddl_dacl(sddl)
        assert "P" not in flags, (rel, sddl)
        assert any(";BU)" in ace or "S-1-5-32-545" in ace for ace in aces), (rel, sddl)
    assert not list(www.glob(".envelock-pack-*"))                      # no staging left behind


def test_pack_staging_is_not_mkdtemp(tmp_path, material, monkeypatch):
    """The staging folder is made with the folder's normal permissions, not by tempfile.mkdtemp (whose
    protected ACL leaked into the package on Windows), and it is gone after a pack, failed or not."""
    monkeypatch.setattr(tempfile, "mkdtemp", lambda *a_, **k: pytest.fail("mkdtemp used for staging"))
    src = source_tree(tmp_path, {"index.php": b"<?php echo 1;"})
    pack(material, src, tmp_path / "out")
    assert (tmp_path / "out" / "index.php").is_file()
    assert not list(tmp_path.glob(".envelock-pack-*"))


@pytest.mark.parametrize("encoding", ["utf-16", "utf-16-be", "utf-8-sig"])
def test_password_file_with_a_bom_is_read_as_its_text(tmp_path, monkeypatch, encoding):
    """Windows PowerShell 5.1 writes password files with a BOM (UTF-16 by `>`/Out-File, UTF-8 by
    Set-Content -Encoding utf8). Read raw, the BOM and every NUL counted: "short" passed the 16-character
    minimum, and a key made from such a file could not be opened by typing the same password."""
    p = tmp_path / "password"
    raw = "short\r\n".encode(encoding)
    if encoding == "utf-16-be":
        raw = b"\xfe\xff" + raw
    a.secret_write(p, raw)
    monkeypatch.setenv("ENVELOCK_PASSWORD_FILE", str(p))
    with pytest.raises(ValueError, match="at least 16 characters"):
        a.password_from_user()
    text = "correct horse battery staple"
    q = tmp_path / "password2"
    raw = (text + "\r\n").encode(encoding)
    if encoding == "utf-16-be":
        raw = b"\xfe\xff" + raw
    a.secret_write(q, raw)
    monkeypatch.setenv("ENVELOCK_PASSWORD_FILE", str(q))
    assert a.password_from_user() == text.encode("utf-8")
    key = tmp_path / "owner.enc.json"
    a.save_json(key, a.make_owner(), a.password_from_user())
    # The same password typed (or kept in a plain UTF-8 file) opens it.
    assert a.read_config(key, "envelock-owner", text.encode("utf-8"))["kind"] == "envelock-owner"


def test_key_made_from_a_bom_password_file_before_the_fix_still_opens(tmp_path, monkeypatch):
    """Compatibility: a key encrypted with the RAW bytes of a UTF-16 password file (as before the fix)
    still opens with that same file; the wrong file still fails."""
    text = "correct horse battery staple"
    raw = (text + "\r\n").encode("utf-16")
    p = tmp_path / "password"
    a.secret_write(p, raw)
    key = tmp_path / "owner.enc.json"
    a.save_json(key, a.make_owner(), raw.rstrip(b"\r\n"))        # what the old reading produced
    monkeypatch.setenv("ENVELOCK_PASSWORD_FILE", str(p))
    assert a.read_config(key, "envelock-owner")["kind"] == "envelock-owner"
    other = tmp_path / "other"
    a.secret_write(other, "another long password!!".encode("utf-16"))
    monkeypatch.setenv("ENVELOCK_PASSWORD_FILE", str(other))
    with pytest.raises(ValueError, match="Wrong password"):
        a.read_config(key, "envelock-owner")


@posix_only
def test_identity_update_keeps_owner_and_mode_on_posix(tmp_path, material):
    """An identity installed for a rootless loader (0400, the PHP user's) came back 0600 and owned by
    whoever ran `minimum set` / `recipient add`: the loader could no longer read it. The replacement
    keeps the file's owner, group and owner/group-only mode."""
    owner, recipient, _ = material
    path = tmp_path / "identity.bin"
    path.write_bytes(a.add_recipient_to_store(None, recipient, owner))
    os.chmod(path, 0o440)
    before = os.stat(path)
    a.write_store(path, a.add_recipient_to_store(path.read_bytes(), a.make_recipient("r2"), owner))
    after = os.stat(path)
    assert stat.S_IMODE(after.st_mode) == 0o440
    assert (after.st_uid, after.st_gid) == (before.st_uid, before.st_gid)
    if os.geteuid() == 0:
        os.chown(path, 65534, 65534)                                   # nobody, as server-install does
        os.chmod(path, 0o400)
        a.write_store(path, a.add_recipient_to_store(path.read_bytes(), a.make_recipient("r3"), owner))
        after = os.stat(path)
        assert (after.st_uid, after.st_gid, stat.S_IMODE(after.st_mode)) == (65534, 65534, 0o400)


def test_runtime_manifest_over_the_loader_limit_is_refused_at_pack(tmp_path, material, monkeypatch):
    """The loader refuses a runtime manifest over 16 MiB as malformed (refusing every file of the
    package at run time); pack used to write one with exit 0. The limit is lowered here so the test
    stays small."""
    src = source_tree(tmp_path, {f"f{i:03d}.php": b"<?php echo 1;" for i in range(20)})
    monkeypatch.setattr(a, "MANIFEST_BIN_MAX", 600)
    with pytest.raises(ValueError, match="over the loader's limit"):
        pack(material, src, tmp_path / "out", enforce_manifest=True)
    assert not (tmp_path / "out").exists()
    pack(material, src, tmp_path / "out2", enforce_manifest=False)        # without it, packs
    assert a.MANIFEST_BIN_MAX != 16 * 1024 * 1024
    monkeypatch.undo()
    assert a.MANIFEST_BIN_MAX == 16 * 1024 * 1024
    loader = (ROOT / "extension" / "envelock.c").read_text(encoding="utf-8")
    assert "#define ENVELOCK_MANIFEST_MAX (16U * 1024 * 1024)" in loader      # the two limits agree


@needs_php
@pytest.mark.parametrize("reader", ["foreach ($this as $k => $v) { $o[$k] = $v; }",
                                    "$o = (array) $this;",
                                    "$o = get_mangled_object_vars($this);",
                                    "$o = var_export($this, true);"])
def test_obfuscate_properties_leaves_classes_that_read_their_property_names(reader):
    """--obfuscate-properties renamed private properties of a class that reads its own property NAMES
    (a toArray() built with foreach over $this changed its keys from "email" to "a")."""
    head = b"<?php class User { private $email = 'a@x'; public function mail() { return $this->email; } "
    control = a.transform_sources({"u.php": head + b"}"}, PHP, properties=True)[0]["u.php"]
    assert b"$this->email" not in control, control          # the pass does rename a plain class
    src = head + b"public function toArray() { $o = []; " + reader.encode() + b" return $o; } }"
    out = a.transform_sources({"u.php": src}, PHP, properties=True)[0]["u.php"]
    assert b"$this->email" in out and b"private $email" in out, out


def test_server_install_identity_refuses_a_file_that_is_not_an_identity(tmp_path, material):
    """`server-install --identity` installed ANY file: passing the owner key by mistake put the private
    signing key on the server (what the option exists to avoid) and the loader just failed to start."""
    owner_file, _, _ = keyfiles(tmp_path, material)
    out = tmp_path / "srv" / "identity.bin"
    r = run_cli("server-install", "--identity", owner_file, "--out", out)
    assert r.returncode != 0 and "not an Envelock server identity file" in r.stderr, r.stderr
    assert not out.exists()


@pytest.mark.parametrize("option", ["--machine", "--domain", "--ip"])
def test_licence_issue_refuses_an_empty_binding(tmp_path, material, option):
    """--machine "$FP" with an empty FP (a failed capture in a script) issued an UNBOUND licence with
    exit 0, granting more than was asked; omitting the option is how to ask for no binding."""
    owner_file, _, _ = keyfiles(tmp_path, material)
    lic = tmp_path / "licence.bin"
    for empty in ("", "  "):
        r = run_cli("licence", "issue", "--owner", owner_file, "--out", lic, "--days", "30", option, empty)
        assert r.returncode != 0 and "is empty" in r.stderr, r.stderr
        assert not lic.exists()
    assert run_cli("licence", "issue", "--owner", owner_file, "--out", lic, "--days", "30").returncode == 0


def test_verify_can_pin_project_and_minimum_serial(tmp_path, material):
    """verify only checked a package against its OWN manifest, so a whole package swapped for another
    package of the same developer (an older release, another project) passed. --project and
    --min-serial pin what is expected."""
    owner, recipient, _ = material
    owner_file, _, _ = keyfiles(tmp_path, material)
    src = source_tree(tmp_path, {"index.php": b"<?php echo 1;"})
    project = str(uuid.uuid4())
    out = tmp_path / "pkg"
    a.pack_tree(src, out, [a.recipient_public(recipient)], owner, project, manifest=True, serial=5)
    dev = tmp_path / "dev.json"
    dev.write_text(json.dumps(a.developer_public(owner)), encoding="utf-8")
    base = ["verify", "--package", out, "--developer", dev]
    assert run_cli(*base).returncode == 0
    assert run_cli(*base, "--project", project, "--min-serial", "5").returncode == 0
    wrong = run_cli(*base, "--project", str(uuid.uuid4()))
    assert wrong.returncode == 1 and "is not the expected" in wrong.stdout
    old = run_cli(*base, "--min-serial", "6")
    assert old.returncode == 1 and "below the expected minimum" in old.stdout
    assert run_cli(*base, "--project", "not-a-uuid").returncode != 0


@posix_only
def test_licence_written_into_new_nested_folders_is_reachable(tmp_path):
    """write_public made only the IMMEDIATE parent traversable: under the CLI's umask 077 the other
    folders it created stayed 0700 and a non-root reader could not reach the licence."""
    old = os.umask(0o077)
    try:
        target = tmp_path / "lic" / "a" / "b" / "licence.bin"
        a.write_public(target, b"LICENCE")
    finally:
        os.umask(old)
    for folder in (tmp_path / "lic", tmp_path / "lic" / "a", tmp_path / "lic" / "a" / "b"):
        assert stat.S_IMODE(os.stat(folder).st_mode) == 0o755, folder
    # A folder that already existed is left as the administrator set it.
    os.chmod(tmp_path / "lic", 0o750)
    a.write_public(tmp_path / "lic" / "c" / "licence.bin", b"LICENCE")
    assert stat.S_IMODE(os.stat(tmp_path / "lic").st_mode) == 0o750


# --- audit 2026-11-29: one signing key, one developer ------------------------------------------------

def test_a_descriptor_cannot_claim_another_developers_key():
    """B's recovery key set to A's primary (public data) made the loader give A's packages to B."""
    alice = a.make_owner(with_recovery=True)
    store = a.add_recipient_to_store(None, a.make_recipient("srv"), alice)
    mallory = a.developer_public(a.make_owner())
    mallory["recovery_public"] = alice["signing_public"]
    with pytest.raises(ValueError, match="two developers"):
        a.set_developer(store, mallory)
    _, developers = a.parse_identity_store(store)
    with pytest.raises(ValueError, match="two developers"):
        a.build_identity_store([a.parse_identity_store(store)[0][0]],
                               developers + [developers[0][:32] + bytes(32)])


def test_developer_set_promotes_the_recovery_key_in_place_and_keeps_the_minimums():
    owner = a.make_owner(with_recovery=True)
    project = "6a7f4d3e-2b1c-4d5e-8f90-123456789abc"
    store = a.add_recipient_to_store(None, a.make_recipient("srv"), owner)
    old_primary = bytes.fromhex(owner["signing_public"])
    store = a.set_minimum(store, project, 7, old_primary)
    promoted = a.promote_recovery(owner)
    with pytest.raises(ValueError, match="developer set"):
        a.add_recipient_to_store(store, a.make_recipient("srv2"), promoted)
    store = a.set_developer(store, a.developer_public(promoted))
    _, developers = a.parse_identity_store(store)
    assert developers == [bytes.fromhex(promoted["signing_public"]) + bytes.fromhex(promoted["recovery_public"])]
    minimums = a.identity_minimums(store)
    assert minimums == {(a.uuid.UUID(project).bytes, bytes.fromhex(promoted["signing_public"])): 7}


# --- audit 2026-11-29: encoder ---------------------------------------------------------------------

def test_a_name_the_runtime_manifest_refuses_is_refused_at_pack(tmp_path, material):
    """A backslash in an asset name passes --target linux, but the loader refuses any manifest entry
    holding one, and with it every file of the package: refuse it when packing."""
    if os.name == "nt":
        pytest.skip("a backslash cannot be part of a file name on Windows")
    src = source_tree(tmp_path, {"index.php": b"<?php echo 1;", "a\\b.css": b"body{}"})
    with pytest.raises(ValueError, match="runtime manifest refuses"):
        pack(material, src, tmp_path / "out", assets=["*.css"], target_os="linux", enforce_manifest=True)


def test_a_large_store_backup_is_not_copied_as_an_asset(tmp_path, material):
    big = b'{\n  "kind": "envelock-store-backup",\n  "ciphertext": "' + b"A" * 200_000 + b'"\n}\n'
    src = source_tree(tmp_path, {"index.php": b"<?php echo 1;", "keep/store.json": big})
    with pytest.raises(ValueError, match="private configurations"):
        pack(material, src, tmp_path / "out", assets=["keep/*"])


def test_the_manifests_list_what_the_packer_wrote(tmp_path, material, monkeypatch):
    """A file dropped into the staging folder while packing is refused, never signed."""
    src = source_tree(tmp_path, {"index.php": b"<?php echo 1;"})
    real = a.build_manifest

    def planting(root, *args, **kwargs):
        (root / "shell.php").write_bytes(b"<?php system($_GET['c']);")
        return real(root, *args, **kwargs)

    monkeypatch.setattr(a, "build_manifest", planting)
    with pytest.raises(ValueError, match="not written by the packer"):
        pack(material, src, tmp_path / "out", manifest=True)
    assert not (tmp_path / "out").exists()


def test_minimum_from_a_package_refuses_a_folder_mixing_releases(tmp_path, material):
    owner, recipient, _ = material
    project = str(uuid.uuid4())
    src = source_tree(tmp_path, {"a.php": b"<?php echo 1;", "b.php": b"<?php echo 2;"})
    for serial, out in ((5, "old"), (9, "new")):
        a.pack_tree(src, tmp_path / out, [a.recipient_public(recipient)], owner, project, serial=serial)
    identity = a.add_recipient_to_store(None, recipient, owner)
    header, _ = a.package_release_header(tmp_path / "new", identity)
    assert header["serial"] == 9
    shutil.copy(tmp_path / "old" / "a.php", tmp_path / "new" / "aa-leftover.php")
    with pytest.raises(ValueError, match="mixes files of different releases"):
        a.package_release_header(tmp_path / "new", identity)


def test_an_identity_changed_meanwhile_is_not_overwritten(tmp_path, material):
    owner, recipient, _ = material
    path = tmp_path / "identity.bin"
    a.secret_write(path, a.add_recipient_to_store(None, recipient, owner))
    before = a.bounded_read(path, a.IDENTITY_MAX_FILE)
    project = str(uuid.uuid4())
    mine = a.set_minimum(before, project, 5)
    theirs = a.set_minimum(before, project, 10)
    a.write_store(path, theirs, before)                 # the other command wins the race
    with pytest.raises(ValueError, match="changed by another command"):
        a.write_store(path, mine, before)
    assert a.bounded_read(path, a.IDENTITY_MAX_FILE) == theirs


def test_bytecode_refuses_a_deploy_root_others_can_write(tmp_path):
    shared = tmp_path / "shared"
    shared.mkdir()
    if os.name == "nt":
        user = a._current_user_sid_string()
        a._set_windows_dacl(shared, ["(A;OICI;FA;;;SY)", f"(A;OICI;FA;;;{user})", "(A;OICI;0x1301bf;;;BU)"],
                            True)
    else:
        os.chmod(shared, 0o777)
    with pytest.raises(ValueError, match="only you, root or Administrators can write to"):
        a._bytecode_pass({"x.php": b"<?php echo 1;"}, shared / "app")
    assert not (shared / "app").exists()
    assert a._folder_write_problem(tmp_path) is None
