# PyInstaller spec for the Envelock assistant. Build from the repo root:
#   pyinstaller gui/envelock-assistant.spec
# One self-contained window executable per OS (run it on the matching OS; PyInstaller does not
# cross-compile). The encoder and the actions layer travel as data and are loaded by path at
# runtime (via sys._MEIPASS); because they are not statically analysed, every module they import
# is declared below so it is bundled.
import os
import sys

from PyInstaller.utils.hooks import collect_all

root = os.path.abspath(os.getcwd())

# Modules imported by encoder/envelock.py, gui/actions.py and gui/_e2e.py (loaded dynamically,
# so listed here). A missing one only fails at run time inside the frozen exe ("No module named
# 'shlex'" killed --selftest on Windows); tests/test_gui_actions.py checks this list against the
# imports of those three files.
hidden = [
    "argparse", "base64", "calendar", "concurrent.futures", "contextlib", "ctypes", "ctypes.util", "ctypes.wintypes", "fnmatch",
    "getpass", "glob", "hashlib", "hmac", "http.server", "importlib.util", "io", "ipaddress", "json", "os", "re", "secrets", "shlex",
    "shutil", "signal", "socket", "sqlite3", "ssl", "stat", "struct", "subprocess", "tempfile", "threading", "time",
    "types", "unicodedata", "urllib.parse", "urllib.request", "uuid", "zipfile",
]
crypto_datas, crypto_binaries, crypto_hidden = collect_all("cryptography")
# The encoder's other third-party package: pack writes the runtime manifest's fast index with BLAKE3
# (encoder.blake3_hasher). Imported inside a function of a file that travels as data, so PyInstaller
# would not find it on its own; collected whole, like cryptography (it is a compiled module).
blake3_datas, blake3_binaries, blake3_hidden = collect_all("blake3")

a = Analysis(
    [os.path.join(root, "gui", "envelock_gui.py")],
    pathex=[root],
    binaries=crypto_binaries + blake3_binaries,
    datas=[
        (os.path.join(root, "encoder", "envelock.py"), "encoder"),
        (os.path.join(root, "encoder", "virtualize.php"), "encoder"),
        (os.path.join(root, "third_party", "php-parser"), "third_party/php-parser"),
        (os.path.join(root, "gui", "actions.py"), "gui"),
        (os.path.join(root, "gui", "_e2e.py"), "gui"),
    ] + crypto_datas + blake3_datas,
    hiddenimports=hidden + crypto_hidden + blake3_hidden + ["blake3"],
    excludes=["pytest", "numpy", "PIL"],
    noarchive=False,
)
pyz = PYZ(a.pure)
if sys.platform == "darwin":
    # macOS: an application bundle ("Envelock Assistant.app"), built as a folder inside it; a
    # one-file windowed bundle is deprecated by PyInstaller on macOS. Ad-hoc signed by PyInstaller
    # (Apple silicon runs nothing unsigned); not notarized: see docs/BUILDING.md.
    exe = EXE(
        pyz, a.scripts, [],
        exclude_binaries=True,
        name="envelock-assistant",
        console=False,
        strip=False,
        upx=False,
    )
    coll = COLLECT(exe, a.binaries, a.datas, strip=False, upx=False, name="envelock-assistant")
    app = BUNDLE(
        coll,
        name="Envelock Assistant.app",
        bundle_identifier="es.miguelenred.envelock.assistant",
        info_plist={"CFBundleDisplayName": "Envelock Assistant", "NSHighResolutionCapable": True},
    )
else:
    exe = EXE(
        pyz, a.scripts, a.binaries, a.datas, [],
        name="envelock-assistant",
        console=False,          # windowed app, no terminal
        strip=False,
        upx=False,
    )
