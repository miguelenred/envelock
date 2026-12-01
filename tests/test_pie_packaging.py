"""PIE support: composer.json and the Release assets PIE downloads (scripts/package-pie-assets.py).

PIE looks for assets by exact name, so a wrong name is a silent "no binary found" for users: these
tests pin the names against PIE's own scheme (src/Platform/WindowsExtensionAssetName.php and
PrePackagedBinaryAssetName.php in php/pie) and check what the ZIPs contain.
"""

import hashlib
import importlib.util
import json
import re
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "package-pie-assets.py"
spec = importlib.util.spec_from_file_location("package_pie_assets", SCRIPT)
pie = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pie)


def test_composer_json_describes_the_loader_for_pie():
    data = json.loads((ROOT / "composer.json").read_text(encoding="utf-8"))
    assert data["type"] == "php-ext"
    assert re.fullmatch(r"[a-z0-9-]+/[a-z0-9-]+", data["name"])
    ext = data["php-ext"]
    assert ext["extension-name"] == "envelock"
    build = ROOT / ext["build-path"]
    assert (build / "config.m4").is_file() and (build / "config.w32").is_file()
    assert 'PHP_ARG_ENABLE([envelock]' in (build / "config.m4").read_text(encoding="utf-8")
    assert ext["download-url-method"] == ["pre-packaged-binary", "composer-default"]
    # Supported engines only: the range must admit 8.2-8.6 and nothing outside them.
    assert data["require"]["php"] == ">=8.2.0 <8.7.0"
    # No configure option may expose the bytecode emitter or the unsafe runner (ENV-2026-02).
    assert not any("bc" in option.get("name", "") for option in ext.get("configure-options", []))


def test_asset_names_follow_pies_scheme():
    assert pie.windows_asset("1.0.0", "8.4", "nts", "vs17") == "php_envelock-1.0.0-8.4-nts-vs17-x86_64"
    assert pie.windows_asset("1.0.0", "8.2", "ts", "vs16") == "php_envelock-1.0.0-8.2-ts-vs16-x86_64"
    assert pie.linux_asset("1.0.0", "8.4", "zts") == "php_envelock-1.0.0_php8.4-x86_64-linux-glibc-zts"
    assert pie.linux_asset("1.0.0", "8.5", "nts") == "php_envelock-1.0.0_php8.5-x86_64-linux-glibc-nts"


def _run(*args):
    return subprocess.run([sys.executable, "-B", str(SCRIPT), *map(str, args)],
                          capture_output=True, text=True, check=False)


def test_rejects_a_v_prefixed_version(tmp_path):
    result = _run("--version", "v1.0.0", "--out", tmp_path / "out")
    assert result.returncode != 0 and "bare tag" in result.stderr
    assert not (tmp_path / "out").exists()


@pytest.mark.skipif(not (ROOT / "prebuilt" / "loader").is_dir(), reason="source-only tree: no prebuilt loaders")
def test_packages_every_prebuilt_loader(tmp_path):
    out = tmp_path / "pie"
    result = _run("--version", "1.0.0", "--out", out)
    assert result.returncode == 0, result.stderr
    names = sorted(p.name for p in out.glob("*.zip"))
    windows = [n for n in names if "-linux-" not in n]
    linux = [n for n in names if "-linux-" in n]
    assert len(windows) == len(list((ROOT / "prebuilt/loader/windows-x64").glob("*/php_envelock.dll")))
    assert len(linux) == len(list((ROOT / "prebuilt/loader/linux-x86_64").glob("*/envelock.so")))
    for name in windows:
        members = zipfile.ZipFile(out / name).namelist()
        assert members[0] == name[:-4] + ".dll" and {"LICENSE", "NOTICE"} <= set(members)
    for name in linux:
        members = zipfile.ZipFile(out / name).namelist()
        assert members[0] == "envelock.so" and {"LICENSE", "NOTICE"} <= set(members)
    listed = dict(reversed(line.split("  ", 1)) for line in (out / "SHA256SUMS").read_text().splitlines())
    assert sorted(listed) == names
    for name in names:
        assert listed[name] == hashlib.sha256((out / name).read_bytes()).hexdigest()
    # Deterministic: the same input gives byte-identical assets.
    again = tmp_path / "again"
    assert _run("--version", "1.0.0", "--out", again).returncode == 0
    assert (again / "SHA256SUMS").read_text() == (out / "SHA256SUMS").read_text()
    # LF line ends on every system, so `sha256sum -c SHA256SUMS` works on the Linux side too.
    assert b"\r" not in (out / "SHA256SUMS").read_bytes()


def _fake_elf(build_id, machine=62):
    import struct
    head = bytearray(64)
    head[0:4], head[4] = b"\x7fELF", 2
    head[18:20] = struct.pack("<H", machine)                # 62 = x86-64, 183 = AArch64
    return bytes(head) + b"\0module\0" + build_id + b"\0"


def _fake_pe(build_id, linker_minor=29):
    import struct
    data = bytearray(0x200)
    data[0:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x80)
    data[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<H", data, 0x84, 0x8664)
    data[0x80 + 24 + 2], data[0x80 + 24 + 3] = 14, linker_minor
    return bytes(data) + build_id + b"\0"


@pytest.mark.parametrize("rel, data, problem", [
    # an NTS module in the ZTS folder
    ("loader/linux-x86_64/php-8.4-zts/envelock.so", _fake_elf(b"API20240924,NTS"),
     "build id API20240924,NTS, but this folder needs API20240924,TS"),
    # an 8.2 module in the 8.5 folder
    ("loader/linux-x86_64/php-8.5-nts/envelock.so", _fake_elf(b"API20220829,NTS"),
     "build id API20220829,NTS, but this folder needs API20250925,NTS"),
    # an 8.2 DLL in the 8.3 folder: both vs16, so the linker check alone passed it
    ("loader/windows-x64/php-8.3-nts/php_envelock.dll", _fake_pe(b"API20220829,NTS,VS16"),
     "build id API20220829,NTS,VS16, but this folder needs API20230831,NTS,VS16"),
    # a TS DLL in the NTS folder
    ("loader/windows-x64/php-8.3-nts/php_envelock.dll", _fake_pe(b"API20230831,TS,VS16"),
     "needs API20230831,NTS,VS16"),
])
def test_refuses_a_binary_copied_into_the_wrong_folder(tmp_path, rel, data, problem):
    """Audit 2026-11-17: the folder decides the PIE asset name, and nothing checked that the binary
    in it was built for that PHP: an 8.2 DLL in php-8.3-nts/ (same linker generation) or an NTS .so in
    php-8.4-zts/ was published under the wrong name and failed to load for everyone. The build id PHP
    itself checks at load time must match the folder."""
    fake = tmp_path / "prebuilt"
    (fake / rel).parent.mkdir(parents=True)
    (fake / rel).write_bytes(data)
    (fake / "SHA256SUMS").write_text(f"{hashlib.sha256(data).hexdigest()}  {rel}\n")
    result = _run("--version", "1.0.0", "--prebuilt", fake, "--out", tmp_path / "out")
    assert result.returncode != 0 and problem in result.stderr, result.stderr
    assert not (tmp_path / "out").exists()


def test_accepts_a_binary_built_for_its_folder(tmp_path):
    fake = tmp_path / "prebuilt"
    files = {"loader/linux-x86_64/php-8.4-zts/envelock.so": _fake_elf(b"API20240924,TS"),
             "loader/windows-x64/php-8.5-ts/php_envelock.dll": _fake_pe(b"API20250925,TS,VS17", 44)}
    lines = []
    for rel, data in files.items():
        (fake / rel).parent.mkdir(parents=True)
        (fake / rel).write_bytes(data)
        lines.append(f"{hashlib.sha256(data).hexdigest()}  {rel}")
    (fake / "SHA256SUMS").write_text("\n".join(lines) + "\n")
    result = _run("--version", "1.0.0", "--prebuilt", fake, "--out", tmp_path / "out")
    assert result.returncode == 0, result.stderr
    assert len(list((tmp_path / "out").glob("*.zip"))) == 2


@pytest.mark.skipif(not (ROOT / "prebuilt" / "loader" / "windows-x64").is_dir(), reason="no prebuilt Windows loaders")
def test_refuses_a_binary_that_is_not_the_listed_one(tmp_path):
    fake = tmp_path / "prebuilt"
    rel = "loader/windows-x64/php-8.4-nts/php_envelock.dll"
    (fake / rel).parent.mkdir(parents=True)
    data = bytearray((ROOT / "prebuilt" / rel).read_bytes())
    (fake / "SHA256SUMS").write_text(f"{hashlib.sha256(data).hexdigest()}  {rel}\n")
    data[-1] ^= 1
    (fake / rel).write_bytes(bytes(data))
    result = _run("--version", "1.0.0", "--prebuilt", fake, "--out", tmp_path / "out")
    assert result.returncode != 0 and "SHA256SUMS" in result.stderr
    assert not (tmp_path / "out").exists()
    shutil.rmtree(fake)


@pytest.mark.parametrize("linker_minor, compiler", [(29, "vs16"), (44, "vs17"), (49, "vs17"), (50, "vs18")])
def test_the_windows_compiler_tag_follows_the_linker_version(linker_minor, compiler):
    """VS16 = MSVC 14.2x, VS17 = 14.3x-14.4x, VS18 (Visual Studio 2026) = 14.5x: PHP 8.6's official
    Windows builds are VS18, so a PIE asset for 8.6 must say vs18 (PIE matches the name exactly)."""
    assert pie.pe_compiler(_fake_pe(b"API20261112,NTS,VS18", linker_minor)) == compiler
    assert pie.OFFICIAL_COMPILER["8.6"] == "vs18" and pie.MODULE_API["8.6"] == "20261112"


def _fake_macho(build_id, cpu=0x0100000C):
    import struct
    head = bytearray(32)
    head[0:4] = b"\xcf\xfa\xed\xfe"                        # 64-bit little-endian Mach-O
    struct.pack_into("<I", head, 4, cpu)                  # CPU_TYPE_ARM64
    struct.pack_into("<I", head, 12, 8)                   # MH_BUNDLE, what phpize builds
    return bytes(head) + b"\0module\0" + build_id + b"\0"


def test_macos_loaders_are_packaged_under_pies_darwin_name(tmp_path):
    """PIE looks for php_<ext>-<ver>_php<8.x>-arm64-darwin-bsdlibc-nts.zip (its LibcFlavour for every
    macOS is bsdlibc) holding <ext>.so, as on Linux."""
    assert pie.macos_asset("1.2.0", "8.4", "nts") == "php_envelock-1.2.0_php8.4-arm64-darwin-bsdlibc-nts"
    fake = tmp_path / "prebuilt"
    rel = "loader/macos-arm64/php-8.6-nts/envelock.so"
    data = _fake_macho(b"API20261112,NTS")
    (fake / rel).parent.mkdir(parents=True)
    (fake / rel).write_bytes(data)
    (fake / "SHA256SUMS").write_text(f"{hashlib.sha256(data).hexdigest()}  {rel}\n")
    result = _run("--version", "1.2.0", "--prebuilt", fake, "--out", tmp_path / "out")
    assert result.returncode == 0, result.stderr
    import zipfile
    with zipfile.ZipFile(tmp_path / "out" / "php_envelock-1.2.0_php8.6-arm64-darwin-bsdlibc-nts.zip") as z:
        assert z.read("envelock.so") == data


def test_an_x86_64_mach_o_is_refused_for_the_arm64_folder(tmp_path):
    fake = tmp_path / "prebuilt"
    rel = "loader/macos-arm64/php-8.4-nts/envelock.so"
    data = _fake_macho(b"API20240924,NTS", cpu=0x01000007)
    (fake / rel).parent.mkdir(parents=True)
    (fake / rel).write_bytes(data)
    (fake / "SHA256SUMS").write_text(f"{hashlib.sha256(data).hexdigest()}  {rel}\n")
    result = _run("--version", "1.2.0", "--prebuilt", fake, "--out", tmp_path / "out")
    assert result.returncode != 0 and "not an arm64 Mach-O" in result.stderr


def test_new_platform_asset_names_are_pies():
    """Linux arm64 and musl, macOS Intel and ZTS: PIE's spelling (php/pie src/Platform: aarch64 is
    "arm64", the libc is glibc|musl|bsdlibc, the thread safety -nts|-zts)."""
    assert pie.linux_asset("1.3.0", "8.4", "nts", "arm64", "glibc") == "php_envelock-1.3.0_php8.4-arm64-linux-glibc-nts"
    assert pie.linux_asset("1.3.0", "8.4", "nts", "x86_64", "musl") == "php_envelock-1.3.0_php8.4-x86_64-linux-musl-nts"
    assert pie.macos_asset("1.3.0", "8.4", "zts", "x86_64") == "php_envelock-1.3.0_php8.4-x86_64-darwin-bsdlibc-zts"


@pytest.mark.parametrize("rel, data, asset", [
    ("loader/linux-aarch64/php-8.4-nts/envelock.so", _fake_elf(b"API20240924,NTS", 183),
     "php_envelock-1.3.0_php8.4-arm64-linux-glibc-nts.zip"),
    ("loader/linux-x86_64-musl/php-8.3-zts/envelock.so", _fake_elf(b"API20230831,TS"),
     "php_envelock-1.3.0_php8.3-x86_64-linux-musl-zts.zip"),
    ("loader/linux-aarch64-musl/php-8.5-nts/envelock.so", _fake_elf(b"API20250925,NTS", 183),
     "php_envelock-1.3.0_php8.5-arm64-linux-musl-nts.zip"),
    ("loader/macos-x86_64/php-8.6-zts/envelock.so", _fake_macho(b"API20261112,TS", cpu=0x01000007),
     "php_envelock-1.3.0_php8.6-x86_64-darwin-bsdlibc-zts.zip"),
])
def test_new_platform_loaders_are_packaged(tmp_path, rel, data, asset):
    fake = tmp_path / "prebuilt"
    (fake / rel).parent.mkdir(parents=True)
    (fake / rel).write_bytes(data)
    (fake / "SHA256SUMS").write_text(f"{hashlib.sha256(data).hexdigest()}  {rel}\n")
    result = _run("--version", "1.3.0", "--prebuilt", fake, "--out", tmp_path / "out")
    assert result.returncode == 0, result.stderr
    with zipfile.ZipFile(tmp_path / "out" / asset) as z:
        assert z.read("envelock.so") == data


@pytest.mark.parametrize("rel, data, problem", [
    ("loader/linux-aarch64/php-8.4-nts/envelock.so", _fake_elf(b"API20240924,NTS"), "not an AArch64 ELF"),
    ("loader/linux-x86_64-musl/php-8.4-nts/envelock.so", _fake_elf(b"API20240924,NTS", 183), "not an x86-64 ELF"),
    ("loader/macos-x86_64/php-8.4-nts/envelock.so", _fake_macho(b"API20240924,NTS"), "not an x86_64 Mach-O"),
])
def test_a_binary_of_another_architecture_is_refused(tmp_path, rel, data, problem):
    fake = tmp_path / "prebuilt"
    (fake / rel).parent.mkdir(parents=True)
    (fake / rel).write_bytes(data)
    (fake / "SHA256SUMS").write_text(f"{hashlib.sha256(data).hexdigest()}  {rel}\n")
    result = _run("--version", "1.3.0", "--prebuilt", fake, "--out", tmp_path / "out")
    assert result.returncode != 0 and problem in result.stderr, result.stderr
