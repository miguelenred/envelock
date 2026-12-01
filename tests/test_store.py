"""The per-user store (SQLite): keys, projects and their options, the optional master password with
its recovery code, and encrypted backups. Nothing secret may ever be readable in the file."""

import base64
import json
import os
import re
import sqlite3
import stat
import subprocess
import sys

import pytest
from test_encoder import ROOT, a

ENCODER = str(ROOT / "encoder/envelock.py")
KEY_PW = b"a-long-enough-key-password"
MASTER = b"a-long-enough-master-password"
BACKUP_PW = b"a-long-enough-backup-password"


@pytest.fixture
def source(tmp_path):
    src = tmp_path / "src"
    (src / "lib").mkdir(parents=True)
    (src / "index.php").write_text("<?php require __DIR__ . '/lib/a.php'; echo a();\n")
    (src / "lib" / "a.php").write_text("<?php function a() { return 'secret-function-body'; }\n")
    return src


def _store_with_project(tmp_path, source):
    store = a.Store(tmp_path / "st" / "store.sqlite")
    owner = store.add_key(a.make_owner(), "me", KEY_PW)
    server = store.add_key(a.make_recipient("server-1"), "server-1", KEY_PW)
    store.create_project("Shop", {"exclude": ["tests/*"], "no_prepend": True}, str(source),
                         str(tmp_path / "out"), owner, [server])
    return store


def _no_secret_in(path, *needles):
    raw = path.read_bytes()
    for needle in needles:
        assert needle not in raw, needle


def test_store_file_is_private_and_keeps_no_private_key_in_clear(tmp_path, source):
    store = _store_with_project(tmp_path, source)
    owner = store.private_key("me", KEY_PW)
    store.close()
    path = tmp_path / "st" / "store.sqlite"
    if os.name == "nt":
        a.bounded_read(path, 16 * 1024 * 1024, private=True)      # raises unless owner-only DACL
    else:
        assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    _no_secret_in(path, b"signing_private", b"x25519_private", owner["signing_private"].encode())


def test_wrong_key_password_and_missing_password_are_refused(tmp_path, source):
    store = _store_with_project(tmp_path, source)
    with pytest.raises(ValueError, match="Wrong password"):
        store.private_key("me", b"not-the-right-password")
    with pytest.raises(ValueError, match="encrypted"):
        store.private_key("me")
    with pytest.raises(ValueError, match="needs a password"):
        store.add_key(a.make_owner(), "other")
    store.close()


def test_project_pack_matches_pack_with_the_same_options(tmp_path, source):
    store = _store_with_project(tmp_path, source)
    info = store.pack_project("Shop", KEY_PW)
    project = store.project("Shop")
    assert project["history"][-1]["release_id"] == info["release_id"]
    owner = store.private_key("me", KEY_PW)
    recipient = store.public_recipient("server-1")
    store.close()
    direct = a.pack_tree(source, tmp_path / "direct", [recipient], owner, project["uuid"],
                         **a.project_pack_kwargs(project["options"]))
    differs = {"release_id", "serial", "output", "files", "deploy_root"}
    assert {k: v for k, v in info.items() if k not in differs} == \
           {k: v for k, v in direct.items() if k not in differs}
    assert sorted(p.name for p in (tmp_path / "out").rglob("*")) == \
           sorted(p.name for p in (tmp_path / "direct").rglob("*"))


def test_project_options_are_validated(tmp_path, source):
    store = _store_with_project(tmp_path, source)
    with pytest.raises(ValueError, match="Unknown project option"):
        store.update_project("Shop", options={"no_such_flag": True})
    with pytest.raises(ValueError, match="true or false"):
        store.update_project("Shop", options={"strip_comments": "yes"})
    with pytest.raises(ValueError, match="already exists"):
        store.create_project("shop")
    store.close()


def test_a_key_in_use_cannot_be_removed(tmp_path, source):
    store = _store_with_project(tmp_path, source)
    with pytest.raises(ValueError, match="used by: Shop"):
        store.remove_key("server-1")
    store.remove_project("Shop")
    store.remove_key("server-1")
    assert [k["label"] for k in store.keys()] == ["me"]
    store.close()


def test_key_files_made_before_import_into_the_store(tmp_path):
    """Every JSON key file Envelock wrote before imports: an encrypted owner (it keeps its file's
    password in a store without a master password), a plain recipient, a .pub.json and a developer
    descriptor."""
    owner, recipient = a.make_owner(with_recovery=True), a.make_recipient("srv-a")
    a.save_json(tmp_path / "owner.enc.json", owner, KEY_PW)
    a.save_json(tmp_path / "recipient.json", recipient)
    a.write_public(tmp_path / "srv-b.pub.json",
                   json.dumps(a.recipient_public(a.make_recipient("srv-b"))).encode())
    a.write_public(tmp_path / "dev.json", json.dumps(a.developer_public(a.make_owner())).encode())
    store = a.Store(tmp_path / "store.sqlite")
    with pytest.raises(ValueError, match="encrypted: give its password"):
        store.import_key_file(tmp_path / "owner.enc.json")
    store.import_key_file(tmp_path / "owner.enc.json", "me", file_password=KEY_PW)
    store.import_key_file(tmp_path / "recipient.json", store_password=KEY_PW)
    store.import_key_file(tmp_path / "srv-b.pub.json")
    store.import_key_file(tmp_path / "dev.json", "partner")
    kinds = {k["label"]: k["kind"] for k in store.keys()}
    assert kinds == {"me": "envelock-owner", "srv-a": "envelock-recipient",
                     "srv-b": "envelock-recipient-public", "partner": "envelock-developer-public"}
    assert store.private_key("me", KEY_PW) == owner
    assert store.public_recipient("srv-a") == a.recipient_public(recipient)
    with pytest.raises(ValueError, match="already stored"):
        store.import_key_file(tmp_path / "recipient.json", "again", store_password=KEY_PW)
    store.close()


def test_a_project_is_imported_from_a_package_packed_before(tmp_path, source):
    owner, recipient = a.make_owner(), a.make_recipient("srv")
    project = "6a7f4d3e-2b1c-4d5e-8f90-123456789abc"
    a.pack_tree(source, tmp_path / "pkg", [a.recipient_public(recipient)], owner, project,
                no_prepend=True, include_protection=True, enforce_manifest=False)
    store = a.Store(tmp_path / "store.sqlite")
    imported = store.import_project_from_package(tmp_path / "pkg", "Old shop")
    assert imported["uuid"] == project
    assert imported["options"] == {"no_prepend": True, "include_protection": True,
                                   "enforce_manifest": False}
    assert imported["history"][0]["imported"] is True
    with pytest.raises(ValueError, match="already in the store"):
        store.import_project_from_package(tmp_path / "pkg" / "envelock-package.json")
    store.close()


def test_recovery_code_format_and_normalisation():
    code = a.new_recovery_code()
    assert re.fullmatch(r"([0-9A-HJKMNP-TV-Z]{5}-){4}[0-9A-HJKMNP-TV-Z]{5}", code)
    assert a.normalize_recovery_code(code.lower().replace("-", "  ")) == code.replace("-", "").encode()
    assert a.normalize_recovery_code("ILO" + "0" * 22) == b"110" + b"0" * 22
    with pytest.raises(ValueError, match="not a recovery code"):
        a.normalize_recovery_code("too-short")


def test_master_password_seals_every_row_and_unlocks(tmp_path, source):
    store = _store_with_project(tmp_path, source)
    owner = store.private_key("me", KEY_PW)
    code = store.set_master_password(MASTER, lambda label: KEY_PW)
    store.close()
    path = tmp_path / "st" / "store.sqlite"
    _no_secret_in(path, b"Shop", b"server-1", b"tests/*", owner["signing_public"].encode(),
                  owner["signing_private"].encode())
    store = a.Store(path)
    assert store.locked
    with pytest.raises(ValueError, match="locked"):
        store.projects()
    with pytest.raises(ValueError, match="Wrong master password"):
        store.unlock(b"not-the-master-password")
    store.unlock(MASTER)
    assert store.private_key("me") == owner                      # no per-key password any more
    assert store.project("Shop")["options"]["no_prepend"] is True
    store.close()
    # The recovery code opens it too, typed loosely, and resets the password.
    store = a.Store(path)
    store.recover(code.lower().replace("-", " "), b"a-brand-new-master-password")
    store.close()
    store = a.Store(path)
    with pytest.raises(ValueError, match="Wrong master password"):
        store.unlock(MASTER)
    store.unlock(b"a-brand-new-master-password")
    new_code = store.new_recovery_code()
    store.close()
    store = a.Store(path)
    with pytest.raises(ValueError, match="Wrong recovery code"):
        store.unlock_recovery(code)                              # the old code stopped working
    store.unlock_recovery(new_code)
    store.close()


def test_turning_the_master_password_off_gives_keys_their_own_password(tmp_path, source):
    store = _store_with_project(tmp_path, source)
    owner = store.private_key("me", KEY_PW)
    store.set_master_password(MASTER, lambda label: KEY_PW)
    store.remove_master_password(b"one-new-password-for-keys")
    assert not store.has_master and not store.locked
    assert store.private_key("me", b"one-new-password-for-keys") == owner
    store.close()
    _no_secret_in(tmp_path / "st" / "store.sqlite", owner["signing_private"].encode())


def test_a_wrong_key_password_leaves_the_store_unchanged(tmp_path, source):
    store = _store_with_project(tmp_path, source)
    with pytest.raises(ValueError, match="Wrong password for the key"):
        store.set_master_password(MASTER, lambda label: b"not-the-key-password")
    assert not store.has_master
    assert store.private_key("me", KEY_PW)
    store.close()


def test_a_sealed_row_moved_or_a_clear_row_inserted_is_refused(tmp_path, source):
    store = _store_with_project(tmp_path, source)
    store.create_project("Other")
    store.set_master_password(MASTER, lambda label: KEY_PW)
    store.close()
    path = tmp_path / "st" / "store.sqlite"
    db = sqlite3.connect(str(path))
    (b1,), (b2,) = db.execute("SELECT data FROM projects ORDER BY id").fetchall()
    db.execute("UPDATE projects SET data = ? WHERE id = 1", (b2,))
    db.execute("UPDATE projects SET data = ? WHERE id = 2", (b1,))
    db.commit()
    db.close()
    # The commit (an HMAC over the whole row set) refuses the store as soon as it is unlocked.
    store = a.Store(path)
    with pytest.raises(ValueError, match="tampered"):
        store.unlock(MASTER)
    assert store.locked
    store.close()
    db = sqlite3.connect(str(path))
    db.execute("UPDATE projects SET data = ? WHERE id = 1", (b1,))
    db.execute("UPDATE projects SET data = ? WHERE id = 2",
               (b"J1" + json.dumps({"name": "x", "recipient_keys": []}).encode(),))
    db.commit()
    db.close()
    store = a.Store(path)
    with pytest.raises(ValueError, match="tampered"):
        store.unlock(MASTER)
    store.close()


def test_backup_round_trip_wrong_password_and_tampering(tmp_path, source):
    store = _store_with_project(tmp_path, source)
    store.set_master_password(MASTER, lambda label: KEY_PW)
    out = tmp_path / "store.backup"
    store.backup(out, BACKUP_PW)
    store.close()
    _no_secret_in(out, b"Shop", b"server-1")
    with pytest.raises(ValueError, match="Wrong password"):
        a.Store.read_backup(out, b"not-the-backup-password")
    document = json.loads(out.read_text())
    sealed = bytearray(base64.b64decode(document["ciphertext"]))
    sealed[len(sealed) // 2] ^= 1
    tampered = tmp_path / "tampered.backup"
    a.secret_write(tampered, json.dumps(dict(document, ciphertext=base64.b64encode(bytes(sealed)).decode())).encode())
    with pytest.raises(ValueError, match="damaged"):
        a.Store.read_backup(tampered, BACKUP_PW)
    relabelled = tmp_path / "relabelled.backup"
    a.secret_write(relabelled, json.dumps(dict(document, store_id="00" * 16)).encode())
    with pytest.raises(ValueError, match="damaged"):
        a.Store.read_backup(relabelled, BACKUP_PW)
    # Restore over a changed store: the backup's content comes back, the replaced store is kept aside.
    path = tmp_path / "st" / "store.sqlite"
    store = a.Store(path)
    store.unlock(MASTER)
    store.remove_project("Shop")
    store.close()
    info = a.Store.restore(out, BACKUP_PW, path)
    assert info["master_password"] and info["previous_store_kept_as"]
    assert os.path.exists(info["previous_store_kept_as"])
    store = a.Store(path)
    store.unlock(MASTER)
    assert [p["name"] for p in store.projects()] == ["Shop"]
    store.close()


def test_restore_refuses_a_backup_of_something_else(tmp_path):
    fake = tmp_path / "fake.backup"
    a.secret_write(fake, b'{"kind": "envelock-encrypted"}')
    with pytest.raises(ValueError, match="not an Envelock store backup"):
        a.Store.restore(fake, BACKUP_PW, tmp_path / "store.sqlite")
    assert not (tmp_path / "store.sqlite").exists()


@pytest.fixture
def cli(tmp_path):
    secrets_ = {}
    for name, value in (("key", KEY_PW), ("master", MASTER), ("backup", BACKUP_PW),
                        ("new", b"another-long-master-password")):
        secrets_[name] = tmp_path / f"{name}.txt"
        a.secret_write(secrets_[name], value)
    env = dict(os.environ, ENVELOCK_PASSWORD_FILE=str(secrets_["key"]),
               ENVELOCK_MASTER_PASSWORD_FILE=str(secrets_["master"]),
               ENVELOCK_BACKUP_PASSWORD_FILE=str(secrets_["backup"]),
               ENVELOCK_NEW_MASTER_PASSWORD_FILE=str(secrets_["new"]))
    env.pop("ENVELOCK_STORE", None)
    store = tmp_path / "cli" / "store.sqlite"

    def run(group, *argv):
        return subprocess.run([sys.executable, ENCODER, group, "--store", str(store), *map(str, argv)],
                              capture_output=True, text=True, stdin=subprocess.DEVNULL, env=env)

    run.env, run.store, run.secrets = env, store, secrets_
    return run


def test_cli_store_and_project_flow(cli, tmp_path, source):
    assert cli("store", "status").returncode == 1                         # no store yet
    assert cli("store", "add-owner", "--label", "me").returncode == 0
    assert cli("store", "add-recipient", "--label", "srv").returncode == 0
    r = cli("project", "new", "Demo", "--source", source, "--output", tmp_path / "o1",
            "--owner-key", "me", "--recipient-key", "srv")
    assert r.returncode == 0, r.stderr
    r = cli("project", "set", "Demo", "--no-prepend", "--exclude", "tests/*", "--no-manifest")
    assert r.returncode == 0, r.stderr
    options = json.loads(r.stdout)["options"]
    assert options == {"no_prepend": True, "exclude": ["tests/*"], "enforce_manifest": False}
    r = cli("project", "set", "Demo", "--clear", "no-prepend", "--clear", "enforce-manifest")
    assert json.loads(r.stdout)["options"] == {"exclude": ["tests/*"]}
    r = cli("project", "pack", "Demo")
    assert r.returncode == 0, r.stderr
    assert (tmp_path / "o1" / "index.php").read_bytes().startswith(b"<?php /* Envelock")
    r = cli("store", "set-master-password")
    assert r.returncode == 0, r.stderr
    code = r.stdout.strip().splitlines()[-1]
    assert re.fullmatch(r"([0-9A-Z]{5}-){4}[0-9A-Z]{5}", code) and "RECOVERY CODE" in r.stderr
    assert json.loads(cli("store", "status").stdout)["locked"] is True
    assert "Demo" in cli("project", "list").stdout
    assert cli("store", "backup", "--out", tmp_path / "b.backup").returncode == 0
    assert cli("store", "restore", "--in", tmp_path / "b.backup").returncode == 0
    code_file = tmp_path / "code.txt"
    a.secret_write(code_file, code.encode())
    cli.env["ENVELOCK_RECOVERY_CODE_FILE"] = str(code_file)
    assert cli("store", "recover").returncode == 0
    cli.env["ENVELOCK_MASTER_PASSWORD_FILE"] = str(cli.secrets["new"])
    assert "Demo" in cli("project", "list").stdout
    r = cli("store", "remove-key", "srv")
    assert r.returncode == 1 and "used by: Demo" in r.stderr
    assert cli("store", "remove-master-password").returncode == 0
    keys = json.loads(cli("store", "keys", "--json").stdout)
    assert [k["label"] for k in keys] == ["me", "srv"]


# -- audit 2026-11-29 ------------------------------------------------------------------------------

def _copy_db(src, dst):
    a.secret_write(dst, b"")
    s, d = sqlite3.connect(str(src)), sqlite3.connect(str(dst))
    s.backup(d)
    s.close()
    d.close()


def test_a_row_put_back_from_an_older_copy_is_refused(tmp_path, source):
    """Same data key, same store, same row id: only the commit tells an old version of a row."""
    store = _store_with_project(tmp_path, source)
    store.set_master_password(MASTER, lambda label: KEY_PW)
    path = tmp_path / "st" / "store.sqlite"
    db = sqlite3.connect(str(path))
    (old_row,) = db.execute("SELECT data FROM projects WHERE id = 1").fetchone()
    db.close()
    store.update_project("Shop", options={"no_prepend": True, "sealed": True})
    store.close()
    db = sqlite3.connect(str(path))
    db.execute("UPDATE projects SET data = ? WHERE id = 1", (old_row,))
    db.commit()
    db.close()
    store = a.Store(path)
    with pytest.raises(ValueError, match="tampered"):
        store.unlock(MASTER)
    store.close()


def test_a_slot_key_swapped_in_the_file_is_refused(tmp_path, source):
    """A recovery slot pointed at an attacker's key would get every later data key: refused."""
    store = _store_with_project(tmp_path, source)
    store.set_master_password(MASTER, lambda label: KEY_PW)
    store.close()
    path = tmp_path / "st" / "store.sqlite"
    db = sqlite3.connect(str(path))
    master = json.loads(db.execute("SELECT v FROM meta WHERE k = 'master'").fetchone()[0])
    master["slots"]["recovery"]["public"] = a.raw_x_public(a.X25519PrivateKey.generate().public_key()).hex()
    db.execute("UPDATE meta SET v = ? WHERE k = 'master'", (json.dumps(master),))
    db.commit()
    db.close()
    store = a.Store(path)
    with pytest.raises(ValueError, match="tampered"):
        store.unlock(MASTER)
    store.close()


def test_changing_the_password_replaces_the_data_key(tmp_path, source):
    """An older copy of the store, opened with the old (leaked) password, reveals nothing written
    after the password was changed; the recovery code keeps working."""
    store = _store_with_project(tmp_path, source)
    code = store.set_master_password(MASTER, lambda label: KEY_PW)
    path = tmp_path / "st" / "store.sqlite"
    old_copy = tmp_path / "st" / "old.sqlite"
    _copy_db(path, old_copy)
    store.change_master_password(b"a-brand-new-master-password")
    store.create_project("Written later")
    store.close()
    old = a.Store(old_copy)
    old.unlock(MASTER)
    db = sqlite3.connect(str(path))
    rows = db.execute("SELECT id, data FROM projects").fetchall()
    db.close()
    for row_id, blob in rows:
        with pytest.raises(ValueError, match="tampered"):
            old._decode("projects", row_id, blob, True)
    old.close()
    store = a.Store(path)
    store.unlock_recovery(code)
    assert {p["name"] for p in store.projects()} == {"Shop", "Written later"}
    store.close()


def test_a_key_added_while_another_window_removes_the_master_password_is_not_kept_in_clear(tmp_path, source):
    store = _store_with_project(tmp_path, source)
    store.set_master_password(MASTER, lambda label: KEY_PW)
    path = tmp_path / "st" / "store.sqlite"
    other = a.Store(path)
    other.unlock(MASTER)
    real_write = a.Store._write

    def racing_write(self):
        if self is store and other.has_master:
            other.remove_master_password(b"one-new-password-for-keys")
        return real_write(self)

    owner = a.make_owner()
    try:
        a.Store._write = racing_write
        with pytest.raises(ValueError, match="removed meanwhile|in clear"):
            store.add_key(owner, "late")
    finally:
        a.Store._write = real_write
    store.close()
    other.close()
    _no_secret_in(path, owner["signing_private"].encode())


def test_setting_the_master_password_refuses_if_the_store_changed_meanwhile(tmp_path, source):
    store = _store_with_project(tmp_path, source)
    other = a.Store(tmp_path / "st" / "store.sqlite")

    def key_password(label):
        if label == "me":
            other.create_project("Added by another window")
        return KEY_PW

    with pytest.raises(ValueError, match="changed while"):
        store.set_master_password(MASTER, key_password)
    assert not store.has_master
    assert {p["name"] for p in other.projects()} == {"Shop", "Added by another window"}
    other.close()
    store.close()


def test_another_window_changing_the_password_is_named(tmp_path, source):
    store = _store_with_project(tmp_path, source)
    store.set_master_password(MASTER, lambda label: KEY_PW)
    other = a.Store(tmp_path / "st" / "store.sqlite")
    other.unlock(MASTER)
    other.change_master_password(b"a-brand-new-master-password")
    other.close()
    with pytest.raises(ValueError, match="changed elsewhere"):
        store.projects()
    store.close()


def test_check_master_password(tmp_path, source):
    store = _store_with_project(tmp_path, source)
    store.set_master_password(MASTER, lambda label: KEY_PW)
    store.check_master_password(MASTER)
    with pytest.raises(ValueError, match="Wrong master password"):
        store.check_master_password(b"not-the-master-password")
    store.close()


CRASHING_WRITER = """
import os, sqlite3, sys
db = sqlite3.connect(sys.argv[1], isolation_level=None)
db.execute("PRAGMA journal_mode=DELETE")
db.execute("PRAGMA cache_size=1")
db.execute("BEGIN IMMEDIATE")
db.execute("UPDATE projects SET data = ?", (b"J1{}",))
db.execute("INSERT INTO projects (data) VALUES (randomblob(300000))")
os._exit(0)
"""


def test_restore_after_a_crash_restores_the_backup_and_keeps_the_old_store_readable(tmp_path, source):
    """A journal left by a writer killed mid-transaction used to be applied to the restored store
    (the old one was renamed away), so the restore brought back the OLD content and the kept copy
    was corrupt (audit 2026-11-29)."""
    path = tmp_path / "st" / "store.sqlite"
    store = a.Store(path)
    for i in range(40):
        store.create_project(f"Before backup {i}")
    out = tmp_path / "store.backup"
    store.backup(out, BACKUP_PW)
    for i in range(20):
        store.create_project(f"After backup {i}")
    store.close()
    subprocess.run([sys.executable, "-c", CRASHING_WRITER, str(path)], check=True)
    assert (tmp_path / "st" / "store.sqlite-journal").exists()
    info = a.Store.restore(out, BACKUP_PW, path)
    store = a.Store(path)
    assert sorted(p["name"] for p in store.projects()) == sorted(f"Before backup {i}" for i in range(40))
    store.close()
    kept = a.Store(info["previous_store_kept_as"])
    assert len(kept.projects()) == 60                      # the crashed transaction rolled back
    kept.close()
    # Two restores in a row never overwrite the copy kept by the first.
    again = a.Store.restore(out, BACKUP_PW, path)
    assert again["previous_store_kept_as"] != info["previous_store_kept_as"]
    assert os.path.exists(info["previous_store_kept_as"])


def test_a_store_in_a_folder_others_can_use_is_refused(tmp_path):
    folder = tmp_path / "shared"
    folder.mkdir()
    if os.name == "nt":
        user = a._current_user_sid_string()
        a._set_windows_dacl(folder, ["(A;OICI;FA;;;SY)", f"(A;OICI;FA;;;{user})", "(A;OICI;FR;;;BU)"], True)
    else:
        os.chmod(folder, 0o777)
    with pytest.raises(ValueError, match="not private"):
        a.Store(folder / "store.sqlite")
    assert not (folder / "store.sqlite").exists()
    made = tmp_path / "made" / "deeper"
    a.Store(made / "store.sqlite").close()                 # a folder the store creates is private
    assert a._store_folder_problem(made) is None


def test_errors_opening_a_store_are_value_errors(tmp_path):
    bad = tmp_path / "store.sqlite"
    a.secret_write(bad, os.urandom(4096))
    with pytest.raises(ValueError):
        a.Store(bad)
    with pytest.raises(ValueError, match="no Envelock store"):
        a.Store(tmp_path / "missing" / "store.sqlite", create=False)
    assert not (tmp_path / "missing").exists()


def test_an_interrupted_creation_leaves_no_empty_store(tmp_path, monkeypatch):
    def fail(*_):
        raise OSError("disk full")

    folder = tmp_path / "st"
    monkeypatch.setattr(a, "_rename_noreplace", fail)
    with pytest.raises(OSError):
        a.Store(folder / "store.sqlite")
    assert list(folder.iterdir()) == []


def test_paths_are_stored_absolute(tmp_path, source, monkeypatch):
    monkeypatch.chdir(source.parent)
    store = a.Store(tmp_path / "st" / "store.sqlite")
    project = store.create_project("Rel", {"deploy_root": "deploy", "php": "php", "bytecode_php": "bin/php"},
                                   "src", "out")
    assert project["source"] == str(source) and project["output"] == str(tmp_path / "out")
    assert project["options"]["deploy_root"] == str(tmp_path / "deploy")
    assert project["options"]["php"] == "php"                       # a command name stays a name
    assert project["options"]["bytecode_php"] == str(tmp_path / "bin" / "php")
    store.close()


def test_recommended_options_keep_the_files_recommend_leaves_in_clear(tmp_path, source):
    (source / "tpl").mkdir()
    (source / "tpl" / "page[1].php").write_text("<h1>No PHP here</h1>\n")
    options = a.recommended_project_options(source)
    assert a.glob.escape("tpl/page[1].php") in options["exclude"]


def test_export_never_overwrites_a_file(tmp_path, source):
    store = _store_with_project(tmp_path, source)
    target = tmp_path / "owner.enc.json"
    target.write_text("the only copy of another key")
    with pytest.raises(ValueError, match="already exists"):
        store.export_key("server-1", target, public=True)
    with pytest.raises(ValueError, match="already exists"):
        store.export_key("me", target, BACKUP_PW, KEY_PW)
    with pytest.raises(ValueError, match="already exists"):
        store.backup(target, BACKUP_PW)
    assert target.read_text() == "the only copy of another key"
    store.close()


def test_cli_clear_names_and_missing_store(cli, tmp_path, source):
    assert cli("project", "list").returncode == 1
    assert not cli.store.exists()                          # a read does not create a store
    assert cli("store", "add-owner", "--label", "me").returncode == 0
    assert cli("project", "new", "Demo", "--source", source, "--output", tmp_path / "o").returncode == 0
    r = cli("project", "set", "Demo", "--no-manifest", "--sealed")
    assert json.loads(r.stdout)["options"] == {"enforce_manifest": False, "sealed": True}
    r = cli("project", "set", "Demo", "--clear", "no-manifest")
    assert json.loads(r.stdout)["options"] == {"sealed": True}
    r = cli("project", "set", "Demo", "--clear", "no-such-flag")
    assert r.returncode == 1 and "not a project option" in r.stderr


def test_cli_project_pack_says_what_pack_says(cli, tmp_path, source):
    assert cli("store", "add-owner", "--label", "me").returncode == 0
    assert cli("store", "add-recipient", "--label", "srv").returncode == 0
    assert cli("project", "new", "Demo", "--source", source, "--output", tmp_path / "o",
               "--owner-key", "me", "--recipient-key", "srv").returncode == 0
    assert cli("project", "set", "Demo", "--sealed").returncode == 0
    r = cli("project", "pack", "Demo")
    assert r.returncode == 0, r.stderr
    assert "Note: --sealed refuses plain PHP" in r.stderr and "Tip: for third-party" in r.stderr


def test_every_command_help_renders(monkeypatch):
    """Release check 2026-11-29: "store --help" and "project --help" crashed, because a help text held
    a bare % (%LOCALAPPDATA%) that argparse reads as a format. Renders the help of the real parser and
    of every command and subcommand under it."""
    import argparse

    class Captured(Exception):
        pass

    def capture(self, *args, **kwargs):
        raise Captured(self)

    monkeypatch.setattr(argparse.ArgumentParser, "parse_args", capture)
    monkeypatch.setattr(sys, "argv", ["envelock"])
    umask = os.umask(0o077)                  # main() sets the umask; give the test's back afterwards
    try:
        with pytest.raises(Captured) as caught:
            a.main()
    finally:
        os.umask(umask)
    seen, todo = [], [("envelock", caught.value.args[0])]
    while todo:
        name, parser = todo.pop()
        assert parser.format_help().startswith("usage:"), name
        seen.append(name)
        for action in parser._actions:
            if isinstance(action, argparse._SubParsersAction):
                todo.extend((f"{name} {sub}", child) for sub, child in action.choices.items())
    assert {"envelock store", "envelock project", "envelock store backup", "envelock project pack",
            "envelock pack"} <= set(seen)
    assert len(seen) > 40, seen


def test_a_recommendation_never_turns_on_what_only_the_user_can_set_up(source):
    """Release check 2026-11-29: recommend suggests --bytecode for code that does not need its own
    source, but bytecode also needs a php of the server's exact build, a pack-time loader with the
    emitter and the deploy path; turned on in a project without them, packing it was refused."""
    rec = {"on": ["--bytecode", "--obfuscate", "--no-prepend"], "off": {"--sealed": "redundant"}}
    assert a.recommendation_left_off(rec) == ["--bytecode"]
    switches = a.recommendation_switches(rec)
    assert "bytecode" not in switches and switches["obfuscate"] and switches["sealed"] is False
    options = a.recommended_project_options(source, rec)
    assert "bytecode" not in options and options["obfuscate"] and options["no_prepend"]


def test_a_recommendation_turns_bytecode_on_once_the_project_set_it_up(source):
    """The other half: a project that already names the php of the server's build, the pack-time
    loader with the emitter and the deploy path takes --bytecode from the recommendation. One of the
    three missing (or empty) still leaves it off."""
    rec = {"on": ["--bytecode", "--obfuscate"], "off": {}}
    ready = {"bytecode_php": "/usr/bin/php8.4", "bytecode_loader": "/opt/emit/envelock.so",
             "deploy_root": "/var/www/app"}
    assert a.bytecode_ready(ready)
    assert a.recommendation_left_off(rec, ready) == []
    assert a.recommendation_switches(rec, ready)["bytecode"] is True
    assert a.recommended_project_options(source, rec, ready)["bytecode"] is True
    for missing in ready:
        partial = dict(ready, **{missing: ""})
        assert not a.bytecode_ready(partial)
        assert a.recommendation_left_off(rec, partial) == ["--bytecode"]
        assert "bytecode" not in a.recommendation_switches(rec, partial)


def test_a_recommended_project_packs_as_it_is(cli, tmp_path, source):
    """`project new --recommend` then `project pack`, as QUICKSTART has them (P2, P4)."""
    import shutil
    if not shutil.which("php"):
        pytest.skip("the recommended options need a php CLI")
    assert cli("store", "add-owner", "--label", "me").returncode == 0
    assert cli("store", "add-recipient", "--label", "srv").returncode == 0
    r = cli("project", "new", "Rec", "--source", source, "--output", tmp_path / "rec-out",
            "--owner-key", "me", "--recipient-key", "srv", "--recommend")
    assert r.returncode == 0, r.stderr
    assert "bytecode" not in json.loads(r.stdout)["options"]
    if "--bytecode" in a.recommend_options(source, set(a.DEFAULT_EXTENSIONS))["on"]:
        assert "recommend also suggests --bytecode" in r.stderr
    r = cli("project", "pack", "Rec")
    assert r.returncode == 0, r.stderr
    assert (tmp_path / "rec-out" / "index.php").read_bytes().startswith(b"<?php")
