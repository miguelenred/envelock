"""The assistant window builds, lists its tabs and switches language. Skipped where there is no
Tkinter or no display (the encoder and its CLI do not need either); run under a display with
`xvfb-run python tests/... ` or the GUI check in CI."""

import importlib.util
import json
import os
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]

tkinter = pytest.importorskip("tkinter")
if not os.environ.get("DISPLAY") and os.name != "nt":
    pytest.skip("no display", allow_module_level=True)

try:
    tkinter.Tk().destroy()
except tkinter.TclError:
    pytest.skip("no usable display", allow_module_level=True)


@pytest.fixture(autouse=True)
def _private_store(tmp_path, monkeypatch):
    """Never touch the user's real store: every window in these tests gets its own."""
    monkeypatch.setenv("ENVELOCK_STORE", str(tmp_path / "store" / "store.sqlite"))


def _load():
    spec = importlib.util.spec_from_file_location("envelock_gui", ROOT / "gui" / "envelock_gui.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _assistant(g, tries=6):
    """Build the Assistant window, retrying the transient Tcl root-creation flake some Windows Tcl
    installs show when many Tk interpreters are created in one run ("couldn't read file ...tk.tcl",
    "tk wasn't installed properly"). It happens inside tk.Tk()'s own init, before any Envelock code
    runs — an environment hiccup reading the stock ttk/*.tcl, not a fault in the window. Each retry
    makes a fresh interpreter; the logic under test is unchanged."""
    import time as _t
    last = None
    for attempt in range(tries):
        try:
            return g.Assistant()
        except tkinter.TclError as error:          # only the init-time "can't read tk.tcl" flake
            if "tk.tcl" not in str(error) and "wasn't installed" not in str(error) \
                    and ".tcl" not in str(error):
                raise
            last = error
            _t.sleep(0.25 * (attempt + 1))
    raise last


def test_window_builds_and_switches_language():
    g = _load()
    app = _assistant(g)
    try:
        en = [app.nb.tab(i, "text") for i in range(len(app.nb.tabs()))]
        assert en[:3] == ["Projects", "Store", "Encrypt a project"] and len(en) == 10 and "Recommend" in en
        assert "Verify" in en and "Licence" in en
        app._switch_language(1)
        es = [app.nb.tab(i, "text") for i in range(len(app.nb.tabs()))]
        assert es[:3] == ["Proyectos", "Almacén", "Cifrar un proyecto"] and len(es) == 10 and "Recomendar" in es
        assert "Verificar" in es and "Licencia" in es
    finally:
        app.destroy()


def test_every_string_has_both_languages():
    g = _load()
    bad = [k for k, v in g.STRINGS.items() if len(v) != 2 or not all(v)]
    assert bad == [], bad


def test_key_saved_notices_format_in_both_languages():
    """The emphatic 'back it up now' notices (the key-saving insistence) must carry the save PATH and
    the password reminder in both languages, and the naming-examples help must mention the patterns."""
    g = _load()
    for key in ("owner_created", "recipient_created"):
        for lang in (0, 1):
            msg = g.STRINGS[key][lang].format(path="/keys/owner-acme.enc.json", pw="PWREMINDER")
            assert "/keys/owner-acme.enc.json" in msg and "PWREMINDER" in msg
    # Both password branches render without a leftover placeholder.
    for lang in (0, 1):
        for pwkey in ("pw_remember", "pw_none"):
            out = g.STRINGS["owner_created"][lang].format(path="p", pw=g.STRINGS[pwkey][lang])
            assert "{" not in out and "}" not in out
    for lang in (0, 1):
        assert ".pub.json" in g.STRINGS["keys_naming"][lang] and ".enc.json" in g.STRINGS["keys_naming"][lang]


def test_wrong_kind_detection_and_name_suggestion(tmp_path):
    import json as _json
    g = _load()
    app = _assistant(g)
    try:
        pub = tmp_path / "s.pub.json"
        pub.write_text(_json.dumps({"kind": "envelock-recipient-public", "format": 2,
                                    "x25519_public": "aa" * 32}))
        owner_like = tmp_path / "o.json"
        owner_like.write_text(_json.dumps({"kind": "envelock-owner", "format": 2}))
        # a public key is wrong where an owner is expected; right where a recipient-public is
        assert app._wrong_kind_message(pub, {"envelock-owner", "envelock-encrypted"})
        assert app._wrong_kind_message(pub, {"envelock-recipient-public"}) is None
        # an owner is wrong in the recipients list
        assert app._wrong_kind_message(owner_like, {"envelock-recipient-public"})
        # name suggestion only fills a bare field, never a chosen path
        var = g.tk.StringVar(value="servidor1.enc.json")
        g._suggest(var, "cliente", ".enc.json")
        assert var.get() == "cliente.enc.json"
        var.set("C:/keys/servidor1.enc.json")
        g._suggest(var, "cliente", ".enc.json")
        assert var.get() == "C:/keys/servidor1.enc.json"
    finally:
        app.destroy()


def test_pack_summary_shows_what_the_cli_prints_to_stderr():
    """Audit 2026-11-17: after a pack the assistant showed only the counts. The syntax errors pack
    found (C-17), the files it could not obfuscate and the C-30 advisory went to stderr, which the
    windowed executable has none of, so the user saw a plain success."""
    g = _load()
    app = _assistant(g)
    try:
        base = {"protected_files": 2, "copied_assets": 0, "project_id": "p", "serial": 1}
        text, warned = app._pack_summary(dict(base), False)
        assert not warned and "2" in text
        info = dict(base, syntax_warnings=['broken.php: syntax error, unexpected token "{"'],
                    files_not_token_transformed=["a.php", "b.php"])
        text, warned = app._pack_summary(info, True)
        assert warned
        assert "broken.php: syntax error" in text and "a.php, b.php" in text
        assert "auto_prepend_file" in text
        # With --bytecode the halted files are still compiled (no source ships): no warning for them.
        text, warned = app._pack_summary(dict(base, files_not_token_transformed=["a.php"],
                                              bytecode=True), False)
        assert not warned and "a.php" not in text
    finally:
        app.destroy()


def test_pack_summary_warns_when_composer_vendor_is_encrypted():
    """The CLI's vendor/ memory warning, in the assistant too: the exclude advice normally, the sizing
    note when 'Include protection' is on (it needs vendor/ packed), and nothing when vendor/ was left out."""
    g = _load()
    app = _assistant(g)
    try:
        base = {"protected_files": 9, "copied_assets": 0, "project_id": "p", "serial": 1}
        vendor = {"files": 3, "bytes": 3 * 1048576}
        text, warned = app._pack_summary(dict(base, vendor_encrypted=vendor), False)
        assert warned and app.t("pack_vendor", n=3, mb="3.0") in text
        assert app.t("pack_vendor_ip", n=3, mb="3.0") not in text
        text, warned = app._pack_summary(dict(base, vendor_encrypted=vendor, include_protection=True), False)
        assert warned and app.t("pack_vendor_ip", n=3, mb="3.0") in text
        assert app.t("pack_vendor", n=3, mb="3.0") not in text
        text, warned = app._pack_summary(dict(base, vendor_encrypted=None), False)
        assert not warned and "vendor/" not in text
    finally:
        app.destroy()


def test_pack_summary_states_the_memory_ceiling_as_information():
    """The CLI's memory ceiling, in the assistant: always shown after a pack, never marking the result as
    a warning; PHP's default memory_limit named only above it; never a misleading 0.0-0.0 MB."""
    g = _load()
    app = _assistant(g)
    try:
        base = {"protected_files": 2, "copied_assets": 0, "project_id": "p", "serial": 1}
        mem = {"protected_files": 2, "protected_source_bytes": 500_000, "worst_case_extra_mb": [1.4, 4.3]}
        text, warned = app._pack_summary(dict(base, memory_estimate=mem), False)
        assert not warned
        assert app.t("pack_memory", n=2, size="488 KB", extra=app.t("mem_range", low="1.4", high="4.3"),
                     limit="") in text
        big = {"protected_files": 2, "protected_source_bytes": 16_800_000, "worst_case_extra_mb": [48.1, 144.2]}
        text, warned = app._pack_summary(dict(base, memory_estimate=big), False)
        assert not warned and app.t("pack_memory_limit", mb=128) in text
        tiny = {"protected_files": 1, "protected_source_bytes": 13, "worst_case_extra_mb": [0.0, 0.0]}
        text, _ = app._pack_summary(dict(base, memory_estimate=tiny), False)
        assert app.t("mem_lt") in text and "13 bytes" in text and "0.0-0.0" not in text
        assert app.t("pack_memory_limit", mb=128) not in text
    finally:
        app.destroy()


def test_files_to_write_are_made_absolute_before_use(tmp_path, monkeypatch):
    """Audit 2026-11-17: a bare suggested name (owner.enc.json) was written to the process's current
    folder and the notice named the bare file only. _need makes every save field absolute first, so
    what is written and what is shown is the full path; read-only fields are left alone."""
    g = _load()
    app = _assistant(g)
    try:
        monkeypatch.chdir(tmp_path)
        frame = g.ttk.Frame(app)
        save = app._row(frame, "out_file", "savefile")
        read = app._row(frame, "owner_file", "file")
        save.set("owner.enc.json")
        read.set("owner.enc.json")
        assert app._need(out_file=save, owner_file=read)
        assert save.get() == str(tmp_path / "owner.enc.json")
        assert read.get() == "owner.enc.json"
        chosen = str(tmp_path / "keys" / "x.enc.json")
        save.set(chosen)
        assert app._need(out_file=save) and save.get() == chosen
    finally:
        app.destroy()


def _drain_until(app, done, seconds=10):
    import time
    end = time.time() + seconds
    while not done() and time.time() < end:
        app._drain()
        app.update()
        time.sleep(0.02)


def test_missing_php_flows(tmp_path, monkeypatch):
    """Windows: offer the official PHP download (then retry) or the VC++ runtime install;
    Linux/macOS: show the install command; declining leaves the normal error to the caller."""
    import sys as _sys
    g = _load()
    app = _assistant(g)
    app._detector.join(60)                # the startup search must not run under the faked platform
    shown, retried = [], []
    monkeypatch.setattr(g.messagebox, "showinfo", lambda *a, **k: shown.append(a[1]))
    monkeypatch.setattr(g.messagebox, "showerror", lambda *a, **k: shown.append(a[1]))
    var = g.tk.StringVar(value="php")
    exe = tmp_path / "php" / "8.4.27" / "php.exe"
    try:
        # Windows, PHP missing, user accepts: downloads next to the assistant, fills the field, retries
        monkeypatch.setattr(_sys, "platform", "win32")
        monkeypatch.setattr(g.messagebox, "askyesno", lambda *a, **k: True)
        monkeypatch.setattr(g.actions, "php_home", lambda: tmp_path / "php")
        monkeypatch.setattr(g.actions, "download_php", lambda dest: exe)
        assert app._fix_php("not_found", "php", var, lambda: retried.append("php"))
        _drain_until(app, lambda: retried)
        assert retried == ["php"] and var.get() == str(exe) and app._php == str(exe)
        # Windows, VC++ runtime missing: installs, then retries
        monkeypatch.setattr(g.actions, "install_vc_redist", lambda work: 0)
        assert app._fix_php("no_vcruntime", str(exe), var, lambda: retried.append("vc"))
        _drain_until(app, lambda: "vc" in retried)
        assert retried[-1] == "vc"
        # Windows, user declines: the caller shows its own error
        monkeypatch.setattr(g.messagebox, "askyesno", lambda *a, **k: False)
        assert not app._fix_php("not_found", "php", var, lambda: retried.append("no"))
        # Linux/macOS: shows the install command, never downloads
        monkeypatch.setattr(_sys, "platform", "linux")
        monkeypatch.setattr(g.actions, "download_php", lambda dest: pytest.fail("no download off Windows"))
        shown.clear()
        assert app._fix_php("not_found", "php", var, lambda: retried.append("linux"))
        assert shown and "php" in shown[0] and "linux" not in retried
    finally:
        monkeypatch.setattr(_sys, "platform", "linux")
        app.destroy()


def test_run_async_refuses_concurrent_operation(monkeypatch):
    """While one operation runs (_busy), a second is refused instead of racing (ENV-18)."""
    g = _load()
    app = _assistant(g)
    try:
        shown = []
        monkeypatch.setattr(g.messagebox, "showinfo", lambda *a, **k: shown.append(a))
        called = []
        app._busy = True
        app._run_async(lambda: called.append(1), lambda r: None)
        assert called == [] and shown, "a concurrent op must be refused and the user told"
    finally:
        app.destroy()


def _widgets(root):
    for child in root.winfo_children():
        yield child
        yield from _widgets(child)


def _inside(widget, frame):
    while widget is not None:
        if widget is frame:
            return True
        widget = widget.master
    return False


def _tab(app, index):
    return app.nametowidget(app.nb.tabs()[index])


def _entries(frame):
    return [w for w in _widgets(frame) if w.winfo_class() == "TEntry"]


def _set(app, entry, value):
    app.setvar(str(entry.cget("textvariable")), value)


def _button(frame, text):
    return next(w for w in _widgets(frame) if w.winfo_class() == "TButton" and w.cget("text") == text)


def test_every_action_handler_checks_busy_before_anything_else(tmp_path, monkeypatch):
    """T-12: while an operation runs, an action button is refused at once -- no password prompt,
    no PHP probe, no dialog, and no change to the output folder (the pack handler used to remove an
    empty output folder before the busy check)."""
    g = _load()
    app = _assistant(g)
    try:
        app._detector.join(60)
        busy, other = [], []
        monkeypatch.setattr(g.messagebox, "showinfo", lambda *a, **k: busy.append(a[1]))
        for name in ("showerror", "showwarning", "askyesno"):
            monkeypatch.setattr(g.messagebox, name, lambda *a, _n=name, **k: other.append(_n))
        monkeypatch.setattr(g.filedialog, "askopenfilename", lambda *a, **k: other.append("open") or "")
        monkeypatch.setattr(app, "_ask_password", lambda *a, **k: other.append("password"))
        monkeypatch.setattr(g.actions, "check_php", lambda *a, **k: other.append("check_php"))
        # A filled-in Encrypt tab whose output folder exists and is empty.
        pack_tab = _tab(app, 2)
        output = tmp_path / "out"
        output.mkdir()
        for entry, value in zip(_entries(pack_tab), ["o.json", "p", str(tmp_path), str(output)]):
            _set(app, entry, value)
        app._busy = True
        recipients_frame = next(w for w in _widgets(pack_tab) if w.winfo_class() == "TLabelframe")
        actions_texts = {app.t(k) for k in (
            "run", "create", "add", "remove", "inspect", "recommend_btn", "unlock", "lock",
            "project_new", "project_import", "project_rename", "project_delete", "project_save",
            "project_recommend", "project_encrypt", "master_set", "master_change", "master_remove",
            "master_new_code", "master_recover", "store_create_owner", "store_create_recipient",
            "store_import", "store_export_public", "store_export_private", "store_remove_key",
            "backup_create", "backup_restore")}
        buttons = [w for w in _widgets(app) if w.winfo_class() == "TButton"
                   and w.cget("text") in actions_texts and not _inside(w, recipients_frame)]
        assert len(buttons) >= 38          # 14 before the store tabs, 24 in them
        for button in buttons:
            busy.clear()
            button.invoke()
            assert busy == [app.t("busy")], button.cget("text")
        assert other == [] and output.is_dir()
    finally:
        app.destroy()


def test_closing_while_busy_asks_and_workers_are_not_daemons(monkeypatch):
    """T-13: closing the window mid-operation used to kill the daemon worker (a key's .tmp file,
    a half-written package). Now the close asks first, and the worker is a normal thread, which
    the interpreter lets finish before the program exits. Audit 2026-11-29: the store the worker
    uses is closed only once it has finished (closing it under the worker aborted the operation)."""
    import threading
    g = _load()
    app = _assistant(g)
    closed, events = [], []

    class FakeStore:
        def close(self):
            events.append("store closed")

    try:
        app._detector.join(60)
        release = threading.Event()
        app._run_async(lambda: release.wait(20), lambda r: events.append("result shown"))
        assert app._busy and app._worker.daemon is False
        app._store = FakeStore()
        monkeypatch.setattr(app, "destroy", lambda: closed.append(1))
        monkeypatch.setattr(g.messagebox, "askyesno", lambda *a, **k: False)
        app._on_close()
        assert closed == []                                     # refused: still running
        monkeypatch.setattr(g.messagebox, "askyesno", lambda *a, **k: True)
        app._on_close()
        assert closed == [] and events == [] and app._closing   # confirmed: hidden, waiting
        release.set()
        app._worker.join(20)
        _drain_until(app, lambda: closed == [1])
        assert closed == [1] and events == ["store closed"]     # then the store, then the window
        assert not app._busy
        app._closing = False
        monkeypatch.setattr(g.messagebox, "askyesno", lambda *a, **k: pytest.fail("not busy: no question"))
        app._on_close()
        assert closed == [1, 1]
    finally:
        g.Assistant.destroy(app)


def test_php_probe_and_inspect_run_off_the_ui_thread(tmp_path, monkeypatch):
    """T-14: the PHP probe (up to 30 s) and Inspect ran on Tk's thread and froze the window."""
    import threading
    g = _load()
    app = _assistant(g)
    try:
        app._detector.join(60)
        threads, errors = [], []
        monkeypatch.setattr(g.messagebox, "showerror", lambda *a, **k: errors.append(a[1]))

        def fake_check(cmd):
            threads.append(threading.current_thread())
            return ("not_found", "")
        monkeypatch.setattr(g.actions, "check_php", fake_check)
        monkeypatch.setattr(app, "_fix_php", lambda *a: False)          # the caller explains
        # Encrypt with "Remove comments": the PHP check happens in a worker, then the error shows.
        pack_tab = _tab(app, 2)
        for entry, value in zip(_entries(pack_tab), ["o.json", "p", str(tmp_path), str(tmp_path / "o")]):
            _set(app, entry, value)
        next(w for w in _widgets(pack_tab) if w.winfo_class() == "Listbox").insert("end", "r.pub.json")
        next(w for w in _widgets(pack_tab) if w.winfo_class() == "TCheckbutton"
             and w.cget("text") == app.t("opt_strip")).invoke()
        _button(pack_tab, app.t("run")).invoke()
        _drain_until(app, lambda: errors)
        assert threads and threads[0] is not threading.main_thread()
        assert errors and "php" in errors[0].lower()
        # Inspect: the result is shown when the worker is done.
        inspected = []
        monkeypatch.setattr(g.actions, "inspect", lambda path: inspected.append(
            threading.current_thread()) or {"kind": "inspected", "path": path.name})
        inspect_tab = _tab(app, 8)                 # 0 projects,1 store,2 pack,3 recommend,4 keys,5 identity,6 rotate,7 licence,8 inspect,9 verify
        _set(app, _entries(inspect_tab)[0], str(tmp_path / "pkg.php"))
        _button(inspect_tab, app.t("inspect")).invoke()
        text = next(w for w in _widgets(inspect_tab) if w.winfo_class() == "Text")
        _drain_until(app, lambda: "inspected" in text.get("1.0", "end"))
        assert inspected and inspected[0] is not threading.main_thread()
        assert '"path": "pkg.php"' in text.get("1.0", "end")
    finally:
        app.destroy()


def test_verify_and_licence_tabs_drive_end_to_end(tmp_path, monkeypatch):
    """The new Verify and Licence tabs wire the window to the actions layer: a signed package verifies
    OK through the Verify tab, and the Licence tab issues a licence and then inspects it. An
    unencrypted owner is used so no password dialog is needed."""
    g = _load()
    pw = b"a-long-enough-password"
    owner = tmp_path / "owner.json"
    g.actions.create_owner(owner, with_recovery=False, password=None, encrypt=False)
    rcpt, pub = tmp_path / "r.enc.json", tmp_path / "r.pub.json"
    g.actions.create_recipient(rcpt, "srv", pw)
    g.actions.export_public(rcpt, pw, pub)
    dev = tmp_path / "dev.json"
    g.actions.export_developer(owner, None, dev)
    src = tmp_path / "app"
    src.mkdir()
    (src / "i.php").write_text("<?php echo 1;")
    pkg = tmp_path / "pkg"
    g.actions.pack(owner, None, [pub], g.actions.new_project(), src, pkg, manifest=True)

    app = _assistant(g)
    # Record every error dialog instead of popping a REAL modal (which would block the headless run
    # forever): a worker that touches Tk raises "main thread is not in main loop", and the handlers
    # must read their widgets on the UI thread so this stays empty.
    errors = []
    monkeypatch.setattr(g.messagebox, "showerror", lambda *a, **k: errors.append(a[1]))
    try:
        app._detector.join(60)
        # Verify tab (index 7): package + developer descriptor -> OK
        verify_tab = _tab(app, 9)
        v_entries = _entries(verify_tab)
        _set(app, v_entries[0], str(pkg))
        _set(app, v_entries[1], str(dev))
        _button(verify_tab, app.t("verify_btn")).invoke()
        v_text = next(w for w in _widgets(verify_tab) if w.winfo_class() == "Text")
        _drain_until(app, lambda: "OK" in v_text.get("1.0", "end") or errors)
        assert not errors, errors
        assert "OK" in v_text.get("1.0", "end") and '"ok": true' in v_text.get("1.0", "end")

        # Licence tab (index 5): issue an unbound licence, then inspect it
        shown = []
        monkeypatch.setattr(g.messagebox, "showinfo", lambda *a, **k: shown.append(a[1]))
        monkeypatch.setattr(g.messagebox, "showwarning", lambda *a, **k: shown.append(a[1]))
        lic_tab = _tab(app, 7)
        l_entries = _entries(lic_tab)
        _set(app, l_entries[0], str(owner))                 # owner file
        lic_path = tmp_path / "lic.bin"
        _set(app, l_entries[1], str(lic_path))              # licence out
        _button(lic_tab, app.t("lic_issue_btn")).invoke()
        _drain_until(app, lambda: shown or errors)
        assert not errors, errors                           # no off-thread Tk access, no failure
        assert lic_path.exists() and shown                  # written, and the user told
        _set(app, _entries(lic_tab)[-1], str(lic_path))     # licence_file field (last entry)
        _button(lic_tab, app.t("lic_inspect_btn")).invoke()
        l_text = next(w for w in _widgets(lic_tab) if w.winfo_class() == "Text")
        _drain_until(app, lambda: "format" in l_text.get("1.0", "end") or errors)
        assert not errors, errors
        assert '"machine": "any"' in l_text.get("1.0", "end")
    finally:
        app.destroy()


def test_drain_survives_a_throwing_callback(monkeypatch):
    """A callback that raises must not kill the drain loop (which would freeze the UI with _busy
    stuck True): _busy is cleared, the error is surfaced, and _drain still reschedules."""
    g = _load()
    app = _assistant(g)
    try:
        errs = []
        monkeypatch.setattr(g.messagebox, "showerror", lambda *a, **k: errs.append(a))
        app._busy = True
        def boom(_):
            raise RuntimeError("boom")
        app._queue.put(("ok", "payload", boom))
        app._drain()                       # must not propagate the exception
        assert app._busy is False and errs  # cleared and surfaced, not wedged
    finally:
        app.destroy()


def test_projects_tab_shows_and_saves_a_stored_project(tmp_path, monkeypatch):
    """The Projects tab lists the store's projects, fills the editor from the one chosen, and Save
    writes the options back (the store is the test's own, see _private_store)."""
    g = _load()
    store = g.actions.a.Store()
    owner = store.add_key(g.actions.a.make_owner(), "me", b"a-long-enough-password")
    server = store.add_key(g.actions.a.make_recipient("srv"), "srv", b"a-long-enough-password")
    store.create_project("Shop", {"no_prepend": True}, str(tmp_path), str(tmp_path / "out"), owner, [server])
    store.close()
    app = _assistant(g)
    try:
        app._detector.join(60)
        info = []
        monkeypatch.setattr(g.messagebox, "showinfo", lambda *a, **k: info.append(a[1]))
        app._startup_unlock()                         # opens the (unprotected) store, refreshes the tabs
        projects_tab = _tab(app, 0)
        listbox = next(w for w in _widgets(projects_tab) if w.winfo_class() == "Listbox")
        assert listbox.get(0, "end") == ("Shop",)
        app._project_id = app._store.project("Shop")["id"]      # as choosing it in the list does
        app._refresh_store_views()
        checks = [w for w in _widgets(projects_tab) if w.winfo_class() == "TCheckbutton"]
        sealed = next(w for w in checks if w.cget("text") == app.t("opt_sealed"))
        sealed.invoke()                               # tick "sealed"
        _button(projects_tab, app.t("project_save")).invoke()
        _drain_until(app, lambda: info)
        assert info == [app.t("project_saved")]
        assert app._store.project("Shop")["options"] == {"no_prepend": True, "sealed": True}
    finally:
        app._close_store()
        app.destroy()


def _projects_app(g, tmp_path, options=None):
    store = g.actions.a.Store()
    owner = store.add_key(g.actions.a.make_owner(), "me", b"a-long-enough-password")
    server = store.add_key(g.actions.a.make_recipient("srv"), "srv", b"a-long-enough-password")
    store.create_project("Shop", options or {"no_prepend": True}, str(tmp_path), str(tmp_path / "out"),
                         owner, [server])
    store.create_project("Other", {}, str(tmp_path), str(tmp_path / "out2"), owner, [server])
    store.close()
    app = _assistant(g)
    app._detector.join(60)
    app._startup_unlock()
    return app


def test_store_tabs_are_safe_while_an_operation_runs(tmp_path, monkeypatch):
    """Audit 2026-11-29: the language switch rebuilt the window under a running operation, and the
    project list could be switched under a running Encrypt now; both are refused while busy, and an
    unsaved edit survives a refresh of the store views."""
    import threading
    g = _load()
    app = _projects_app(g, tmp_path)
    try:
        monkeypatch.setattr(g.messagebox, "showinfo", lambda *a, **k: None)
        projects_tab = _tab(app, 0)
        listbox = next(w for w in _widgets(projects_tab) if w.winfo_class() == "Listbox")
        app.update()
        listbox.selection_set(0)
        listbox.event_generate("<<ListboxSelect>>")
        app.update()
        shop = app._project_id
        assert shop == app._store.project("Shop")["id"]
        # An unsaved tick survives a refresh (as after creating a key in the Store tab).
        checks = [w for w in _widgets(projects_tab) if w.winfo_class() == "TCheckbutton"]
        sealed = next(w for w in checks if w.cget("text") == app.t("opt_sealed"))
        sealed.invoke()
        app._refresh_store_views()
        assert "selected" in sealed.state()
        release = threading.Event()
        app._run_async(lambda: release.wait(20), lambda r: None)
        listbox.selection_clear(0, "end")
        listbox.selection_set(1)
        listbox.event_generate("<<ListboxSelect>>")
        app.update()
        assert app._project_id == shop                       # still the project being worked on
        combo = next(w for w in _widgets(app) if w.winfo_class() == "TCombobox" and w.cget("values"))
        combo.current(1)
        app._switch_language(1, combo)
        assert app.lang == 0 and combo.current() == 0       # refused, and the choice put back
        release.set()
        app._worker.join(20)
        _drain_until(app, lambda: not app._busy)
    finally:
        app._close_store()
        app.destroy()


def test_a_store_that_cannot_be_read_does_not_break_the_window(tmp_path, monkeypatch):
    g = _load()
    app = _projects_app(g, tmp_path)
    try:
        def broken():
            raise ValueError("Damaged or tampered store: its rows were changed")
        monkeypatch.setattr(app._store, "projects", broken)
        app._refresh_store_views()
        assert app.t("err_tampered") in app.status.cget("text") or "tampered" in app.status.cget("text")
        app._switch_language(1)                               # rebuilds without raising
        assert app.lang == 1 and app.status.winfo_exists()
    finally:
        app._close_store()
        app.destroy()


def test_hidden_options_are_shown_and_bytecode_is_refused_clearly(tmp_path, monkeypatch):
    g = _load()
    app = _projects_app(g, tmp_path, {"bytecode": True, "obfuscate_flatten": True})
    try:
        errors = []
        monkeypatch.setattr(g.messagebox, "showerror", lambda *a, **k: errors.append(a[1]))
        app._project_id = app._store.project("Shop")["id"]
        app._refresh_store_views()
        projects_tab = _tab(app, 0)
        labels = [w.cget("text") for w in _widgets(projects_tab) if w.winfo_class() == "TLabel"]
        assert any("--bytecode" in text and "--obfuscate-flatten" in text for text in labels)
        _button(projects_tab, app.t("project_encrypt")).invoke()
        assert errors == [app.t("project_bytecode")]
    finally:
        app._close_store()
        app.destroy()


def test_importing_several_key_files_reports_each(tmp_path, monkeypatch):
    g = _load()
    a = g.actions.a
    good = tmp_path / "srv-b.pub.json"
    a.write_public(good, json.dumps(a.recipient_public(a.make_recipient("srv-b"))).encode())
    dup = tmp_path / "srv-again.pub.json"
    a.write_public(dup, json.dumps(a.recipient_public(a.make_recipient("srv"))).encode())   # label "srv" taken
    app = _projects_app(g, tmp_path)
    try:
        shown, asked = [], []
        monkeypatch.setattr(g.filedialog, "askopenfilenames", lambda **k: (str(dup), str(good)))
        monkeypatch.setattr(g.messagebox, "showinfo", lambda *a, **k: shown.append(a[1]))
        monkeypatch.setattr(g.messagebox, "showwarning", lambda *a, **k: shown.append(a[1]))
        monkeypatch.setattr(app, "_ask_text", lambda *a, **k: asked.append(a[1]) or "srv-renamed")
        _button(_tab(app, 1), app.t("store_import")).invoke()
        _drain_until(app, lambda: len(app._store.keys()) == 4)
        labels = sorted(k["label"] for k in app._store.keys())
        assert labels == ["me", "srv", "srv-b", "srv-renamed"]
        assert any("srv-b.pub.json" in text for text in shown)
        assert asked and "srv-again.pub.json" in asked[0]
    finally:
        app._close_store()
        app.destroy()


def test_store_errors_are_shown_in_the_users_language():
    g = _load()
    app = _assistant(g)
    try:
        app.lang = 1
        text = app._store_error(ValueError("Wrong master password"))
        assert text.startswith(g.STRINGS["err_wrong_master"][1])
        app.lang = 0
        assert app._store_error(ValueError("Wrong master password")) == "Wrong master password"
    finally:
        app.destroy()
