"""Package the prebuilt loaders as the GitHub Release assets that PIE downloads.

Usage:
    python scripts/package-pie-assets.py --version 1.0.0 [--prebuilt prebuilt] [--out dist/pie]

PIE (the PHP Installer for Extensions, https://github.com/php/pie) installs `miguelenred/envelock`
from Packagist and, for each server, looks in the GitHub Release of that version for an asset with
an exact name (docs/BUILDING.md, "Publishing a release for PIE"):

  Windows  php_envelock-{version}-{8.x}-{nts|ts}-{vs16|vs17}-x86_64.zip
           holding the DLL under the same base name (PIE installs it as ext\\php_envelock.dll),
           plus LICENSE and NOTICE (PIE puts other files in php\\extras\\envelock\\).
  Linux    php_envelock-{version}_php{8.x}-{x86_64|arm64}-linux-{glibc|musl}-{nts|zts}.zip
           holding envelock.so at the top level (plus LICENSE and NOTICE).
  macOS    php_envelock-{version}_php{8.x}-{arm64|x86_64}-darwin-bsdlibc-{nts|zts}.zip (PIE names the
           C library of every macOS "bsdlibc"), holding envelock.so at the top level, as on Linux.
(PIE's own spelling, php/pie src/Platform/PrePackagedBinaryAssetName.php: aarch64 is "arm64".)

prebuilt/loader/ folders: windows-x64, linux-x86_64, linux-aarch64, linux-x86_64-musl,
linux-aarch64-musl, macos-arm64, macos-x86_64; each holds php-{8.x}-{nts|ts|zts}/.

Every binary must be listed with its hash in prebuilt/SHA256SUMS (the tested build, nothing else).
Each DLL's compiler tag is read from its PE header (linker 14.2x = vs16, 14.3x/14.4x = vs17, 14.5x = vs18) and must
match the compiler of the official PHP build for that minor. The ZIPs are deterministic, and a
SHA256SUMS of the assets is written next to them. An existing output folder is never overwritten.
"""

import argparse
import hashlib
import re
import struct
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EXTENSION = "envelock"
PHP_MINORS = ("8.2", "8.3", "8.4", "8.5", "8.6")
OFFICIAL_COMPILER = {"8.2": "vs16", "8.3": "vs16", "8.4": "vs17", "8.5": "vs17", "8.6": "vs18"}
# ZEND_MODULE_API_NO of each minor: every extension carries its build id ("API20240924,NTS" on
# Linux, "API20240924,TS,VS17" on Windows), which is what PHP checks when it loads the module.
MODULE_API = {"8.2": "20220829", "8.3": "20230831", "8.4": "20240924", "8.5": "20250925",
              "8.6": "20261112"}
BUILD_ID_RE = re.compile(rb"API[0-9]{8},(?:NTS|TS)(?:,VS[0-9]{2})?")


def expected_build_id(system, minor, ts, compiler=None):
    """The build id a loader for this folder must carry."""
    build_id = f"API{MODULE_API[minor]},{'TS' if ts in ('ts', 'zts') else 'NTS'}"
    if system == "windows":
        build_id += f",{compiler.upper()}"
    return build_id.encode()


def build_id_problem(data, expected):
    """None when the module carries exactly the expected build id, else what is wrong. The folder a
    binary sits in decided its PIE asset name, so an 8.2 DLL copied into php-8.3-nts/ (both vs16) or
    an NTS .so into php-8.4-zts/ was published under the wrong name and failed to load for every
    user who installed it (audit 2026-11-17)."""
    found = sorted(set(BUILD_ID_RE.findall(data)))
    if found == [expected]:
        return None
    shown = ", ".join(f.decode() for f in found) or "none"
    return f"build id {shown}, but this folder needs {expected.decode()}"
ZIP_DATE = (2026, 1, 1, 0, 0, 0)
VERSION_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+(?:-?(?:alpha|beta|RC|rc)[0-9]*)?$")


def windows_asset(version, minor, ts, compiler):
    return f"php_{EXTENSION}-{version}-{minor}-{ts}-{compiler}-x86_64"


# Linux folder architecture -> (PIE's name for it, ELF e_machine); macOS -> Mach-O CPU type.
LINUX_ARCHES = {"x86_64": ("x86_64", 62), "aarch64": ("arm64", 183)}
MACOS_ARCHES = {"arm64": 0x0100000C, "x86_64": 0x01000007}


def linux_asset(version, minor, ts, arch="x86_64", libc="glibc"):
    return f"php_{EXTENSION}-{version}_php{minor}-{arch}-linux-{libc}-{ts}"


def pe_compiler(data):
    """vs16/vs17 from the linker version of an x64 PE image, or raise ValueError."""
    if data[:2] != b"MZ":
        raise ValueError("not a PE image")
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    if data[pe:pe + 4] != b"PE\0\0":
        raise ValueError("not a PE image")
    machine = struct.unpack_from("<H", data, pe + 4)[0]
    if machine != 0x8664:
        raise ValueError(f"not an x64 image (machine 0x{machine:04x})")
    optional = pe + 24
    major, minor = data[optional + 2], data[optional + 3]
    if major == 14 and 20 <= minor <= 29:
        return "vs16"
    if major == 14 and 30 <= minor <= 49:
        return "vs17"
    if major == 14 and minor >= 50:
        return "vs18"            # Visual Studio 2026: the compiler of the official PHP 8.6 builds
    raise ValueError(f"unexpected linker version {major}.{minor}")


def macos_asset(version, minor, ts, arch="arm64"):
    return f"php_{EXTENSION}-{version}_php{minor}-{arch}-darwin-bsdlibc-{ts}"


def is_elf(data, machine):
    """A 64-bit ELF object for the given e_machine (62 = x86-64, 183 = AArch64)."""
    return data[:4] == b"\x7fELF" and data[4] == 2 and struct.unpack_from("<H", data, 18)[0] == machine


def is_elf_x86_64(data):
    return is_elf(data, 62)


def is_macho(data, cputype):
    """A 64-bit little-endian Mach-O of that CPU type (arm64 0x0100000C, x86_64 0x01000007), a
    loadable bundle or dylib, which is what phpize builds on macOS."""
    return len(data) >= 16 and data[:4] == b"\xcf\xfa\xed\xfe" and \
        struct.unpack_from("<I", data, 4)[0] == cputype and struct.unpack_from("<I", data, 12)[0] in (6, 8)


def is_macho_arm64(data):
    return is_macho(data, MACOS_ARCHES["arm64"])


def deterministic_zip(path, members):
    with zipfile.ZipFile(path, "x", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for name, data in members:
            info = zipfile.ZipInfo(name, date_time=ZIP_DATE)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            archive.writestr(info, data)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--version", required=True, help="release version = the git tag, without a leading 'v'")
    parser.add_argument("--prebuilt", default=str(ROOT / "prebuilt"))
    parser.add_argument("--out", default=str(ROOT / "dist" / "pie"))
    args = parser.parse_args(argv)
    if not VERSION_RE.match(args.version):
        sys.exit(f"version {args.version!r}: use the bare tag, e.g. 1.0.0 (PIE matches asset names on it)")
    prebuilt, out = Path(args.prebuilt), Path(args.out)
    sums = {}
    # Accept both the text ("<hash>  name") and binary ("<hash> *name") sha256sum forms, exactly like
    # scripts/check_release.py's SUM_LINE, so the two tools never disagree on the same manifest.
    sum_line = re.compile(r"^([0-9a-fA-F]{64}) [ *](.+?)\s*$")
    for line in (prebuilt / "SHA256SUMS").read_text(encoding="utf-8").splitlines():
        m = sum_line.match(line)
        if m:
            sums[m.group(2)] = m.group(1)
    extras = [(name, (ROOT / name).read_bytes()) for name in ("LICENSE", "NOTICE")]

    plan = []
    for minor in PHP_MINORS:
        for ts in ("nts", "ts"):
            rel = f"loader/windows-x64/php-{minor}-{ts}/php_{EXTENSION}.dll"
            if (prebuilt / rel).is_file():
                plan.append(("windows", minor, ts, rel, "x86_64", None))
        for arch in LINUX_ARCHES:
            for libc in ("glibc", "musl"):
                folder = f"linux-{arch}" + ("-musl" if libc == "musl" else "")
                for ts in ("nts", "zts"):
                    rel = f"loader/{folder}/php-{minor}-{ts}/{EXTENSION}.so"
                    if (prebuilt / rel).is_file():
                        plan.append(("linux", minor, ts, rel, arch, libc))
        for arch in MACOS_ARCHES:
            for ts in ("nts", "zts"):
                rel = f"loader/macos-{arch}/php-{minor}-{ts}/{EXTENSION}.so"
                if (prebuilt / rel).is_file():
                    plan.append(("macos", minor, ts, rel, arch, "bsdlibc"))
    if not plan:
        sys.exit(f"no loaders under {prebuilt / 'loader'}")
    if out.exists():
        sys.exit(f"refusing to overwrite {out}")

    built = []
    errors = []
    for system, minor, ts, rel, arch, libc in plan:
        data = (prebuilt / rel).read_bytes()
        digest = hashlib.sha256(data).hexdigest()
        if sums.get(rel) != digest:
            errors.append(f"{rel}: not listed in prebuilt/SHA256SUMS with this hash")
            continue
        if system == "windows":
            try:
                compiler = pe_compiler(data)
            except ValueError as error:
                errors.append(f"{rel}: {error}")
                continue
            if compiler != OFFICIAL_COMPILER[minor]:
                errors.append(f"{rel}: built with {compiler}, but PHP {minor} for Windows uses {OFFICIAL_COMPILER[minor]}")
                continue
            problem = build_id_problem(data, expected_build_id(system, minor, ts, compiler))
            if problem:
                errors.append(f"{rel}: {problem}")
                continue
            base = windows_asset(args.version, minor, ts, compiler)
            members = [(base + ".dll", data)] + extras
        elif system == "macos":
            if not is_macho(data, MACOS_ARCHES[arch]):
                errors.append(f"{rel}: not an {arch} Mach-O module")
                continue
            problem = build_id_problem(data, expected_build_id(system, minor, ts))
            if problem:
                errors.append(f"{rel}: {problem}")
                continue
            base = macos_asset(args.version, minor, ts, arch)
            members = [(f"{EXTENSION}.so", data)] + extras
        else:
            pie_arch, machine = LINUX_ARCHES[arch]
            if not is_elf(data, machine):
                errors.append(f"{rel}: not an {'x86-64' if arch == 'x86_64' else 'AArch64'} ELF object")
                continue
            problem = build_id_problem(data, expected_build_id(system, minor, ts))
            if problem:
                errors.append(f"{rel}: {problem}")
                continue
            base = linux_asset(args.version, minor, ts, pie_arch, libc)
            members = [(f"{EXTENSION}.so", data)] + extras
        built.append((base + ".zip", members))
    if errors:
        sys.exit("nothing written:\n  " + "\n  ".join(errors))

    out.mkdir(parents=True)
    lines = []
    for name, members in built:
        deterministic_zip(out / name, members)
        lines.append(f"{hashlib.sha256((out / name).read_bytes()).hexdigest()}  {name}")
    # Bytes, not write_text: on Windows write_text turns "\n" into CRLF, and `sha256sum -c` on Linux
    # then looks for file names that end in a carriage return and finds none.
    (out / "SHA256SUMS").write_bytes(("\n".join(lines) + "\n").encode("utf-8"))
    print(f"{len(built)} PIE assets in {out}:")
    for name, _ in built:
        print("  " + name)
    return 0


if __name__ == "__main__":
    sys.exit(main())
