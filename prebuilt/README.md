# Prebuilt binaries

**English** · [Español](../docs/es/PREBUILT.md)

Compiled forms of the Envelock loader (Linux, Windows and macOS), of the assistant (Linux and Windows), of the Python libraries the encoder and the assistant use, and a portable Python ready to run
the commands, so nothing has to be compiled, downloaded or installed. Their source code is in this
repository (`extension/` and [`third_party/`](../third_party/README.md)); how to compile them
yourself: [docs/BUILDING.md](../docs/BUILDING.md).

> **The loaders and the assistants are the 1.2.0 builds (2026-11-29).** The 21 loaders — six for
> Linux x86-64, ten for Windows x64 and five for macOS on Apple silicon — and the macOS assistant were
> built from the 1.2.0 source (tag `1.2.0`, commit `3796216`) by the repository's release workflow
> (`.github/workflows/release.yml`, run 46318816852) on GitHub's runners, which ran
> `tests/test_native.py` against each loader (0 failed on every one) and attested every file with its
> build provenance. They are the same files as the assets of the GitHub Release 1.2.0 that PIE
> installs, and each reports 1.2.0 to PHP. Check one with
> `gh attestation verify <file> --repo miguelenred/envelock`. The Linux and Windows assistants were
> built here from the same commit, on 2026-11-29. The dated descriptions below document the methods;
> `TEST-STATUS.md` holds the build records and `SHA256SUMS` the per-file hashes.

Every file is listed in `SHA256SUMS` (complete distribution only). Check it before use:

```bash
cd prebuilt && sha256sum -c SHA256SUMS                    # Linux
cd prebuilt && shasum -a 256 -c SHA256SUMS                # macOS
```

```powershell
# Windows PowerShell: compare one file with its line in SHA256SUMS
Get-FileHash prebuilt\python-wheels\win_amd64\cryptography-50.0.2-cp311-abi3-win_amd64.whl -Algorithm SHA256
```

The release guard (`scripts/check_release.py`) refuses any file here that is not listed with the
same hash, and any compiled file elsewhere in the repository (the only exception is the upstream
binaries inside `third_party/`, locked the same way by `third_party/SHA256SUMS`).

## PHP loader (`loader/`)

The loader is **generic**: it contains no keys (they live in each server's identity file), so the
same binary serves every project and client on that PHP version. Choose it by system, PHP version
and thread safety (`php -i | findstr /C:"PHP Extension Build"` on Windows,
`php -i | grep "PHP Extension Build"` elsewhere).

| File | PHP | Module API |
|---|---|---|
| `loader/linux-x86_64/php-8.2-nts/envelock.so` | 8.2, non-thread-safe | API20220829,NTS |
| `loader/linux-x86_64/php-8.3-nts/envelock.so` | 8.3, non-thread-safe | API20230831,NTS |
| `loader/linux-x86_64/php-8.4-nts/envelock.so` | 8.4, non-thread-safe | API20240924,NTS |
| `loader/linux-x86_64/php-8.4-zts/envelock.so` | 8.4, thread-safe | API20240924,TS |
| `loader/linux-x86_64/php-8.5-nts/envelock.so` | 8.5, non-thread-safe | API20250925,NTS |
| `loader/linux-x86_64/php-8.6-nts/envelock.so` | 8.6, non-thread-safe | API20261112,NTS |
| `loader/windows-x64/php-8.2-nts/php_envelock.dll` | 8.2, NTS (VS16) | API20220829,NTS,VS16 |
| `loader/windows-x64/php-8.2-ts/php_envelock.dll` | 8.2, TS (VS16) | API20220829,TS,VS16 |
| `loader/windows-x64/php-8.3-nts/php_envelock.dll` | 8.3, NTS (VS16) | API20230831,NTS,VS16 |
| `loader/windows-x64/php-8.3-ts/php_envelock.dll` | 8.3, TS (VS16) | API20230831,TS,VS16 |
| `loader/windows-x64/php-8.4-nts/php_envelock.dll` | 8.4, NTS (VS17) | API20240924,NTS,VS17 |
| `loader/windows-x64/php-8.4-ts/php_envelock.dll` | 8.4, TS (VS17) | API20240924,TS,VS17 |
| `loader/windows-x64/php-8.5-nts/php_envelock.dll` | 8.5, NTS (VS17) | API20250925,NTS,VS17 |
| `loader/windows-x64/php-8.5-ts/php_envelock.dll` | 8.5, TS (VS17) | API20250925,TS,VS17 |
| `loader/windows-x64/php-8.6-nts/php_envelock.dll` | 8.6, NTS (VS18) | API20261112,NTS,VS18 |
| `loader/windows-x64/php-8.6-ts/php_envelock.dll` | 8.6, TS (VS18) | API20261112,TS,VS18 |
| `loader/macos-arm64/php-8.2-nts/envelock.so` | 8.2, non-thread-safe | API20220829,NTS |
| `loader/macos-arm64/php-8.3-nts/envelock.so` | 8.3, non-thread-safe | API20230831,NTS |
| `loader/macos-arm64/php-8.4-nts/envelock.so` | 8.4, non-thread-safe | API20240924,NTS |
| `loader/macos-arm64/php-8.5-nts/envelock.so` | 8.5, non-thread-safe | API20250925,NTS |
| `loader/macos-arm64/php-8.6-nts/envelock.so` | 8.6, non-thread-safe | API20261112,NTS |

**Linux**

- **Requirements:** Linux x86-64 with **glibc 2.28 or newer** — Ubuntu 20.04+, Debian 11+,
  RHEL/AlmaLinux/Rocky/CloudLinux 8+, Amazon Linux 2023 — and **no OpenSSL from the system**: OpenSSL
  3.5.9 is linked into each loader (static, its symbols hidden), so it coexists with whatever OpenSSL
  PHP uses. Not for musl (Alpine) or ARM64 ([docs/HOSTING.md](../docs/HOSTING.md) §2.2).
- **How they were built (2026-11-29, for 1.2.0):** by `release.yml` in an AlmaLinux 8.10 container
  (gcc 8.5, glibc 2.28, pinned by digest) on GitHub's `ubuntu-24.04` runners: `scripts/build-unix.sh`
  with `ENVELOCK_OPENSSL_STATIC` (OpenSSL 3.5.9 built from its release tarball, SHA-256 checked) and
  `ENVELOCK_MAX_GLIBC=2.28`, against PHP 8.2.36, 8.3.37, 8.4.28 (NTS and ZTS), 8.5.13 and 8.6.0 built
  from the php.net tarballs (SHA-256 checked) — the "portable build" of
  [PLATAFORMAS](../docs/PLATAFORMAS.md). Measured in each: it needs only `libc.so.6`, `libdl.so.2` and `libpthread.so.0` (the ZTS one also the dynamic loader), GLIBC_2.25 at most, exports only `get_module` (plus the linker's `__bss_start`/`_edata`/`_end` markers), and carries the version 1.2.0 and no path of the build machine. The sets of 1.1.1 and earlier were built
  the same way here, on AlmaLinux 8.10 under WSL1; a set built on Ubuntu 24.04 before 2026-11-11
  needed glibc 2.38 and the system's OpenSSL 3 (HOST-2).
- **How they were tested:** in the same job, `tests/test_native.py` against each built loader, with an
  identity made for the job and discarded with the runner: 988 passed, 54 skipped, 0 failed on each. The earlier sets were also
  tested on Ubuntu 24.04 with its own PHP and OpenSSL, alongside the system's OpenSSL 1.1.1k in the same
  PHP process, and under real PHP-FPM requests (`TEST-STATUS.md`).
  Install: [MANUAL](../docs/MANUAL.md) §10, or `pie install miguelenred/envelock`.

**Windows x64**

- **Requirements:** PHP for Windows x64 of that version and thread safety (the official
  php.net builds, or any built with the same Visual Studio generation: VS16, VS17 or VS18). The DLL
  uses only what such a PHP already ships: `php8.dll`/`php8ts.dll`, its OpenSSL `libcrypto-3-x64.dll` (OpenSSL 3; `libcrypto-4-x64.dll`, OpenSSL 4, for PHP 8.6) and
  the Visual C++ runtime (measured in each DLL's import table;
  [docs/HOSTING.md](../docs/HOSTING.md) §2.1). Install: [MANUAL](../docs/MANUAL.md) §11.
- **How they were built and tested (2026-11-29, for 1.2.0):** by `release.yml` with
  `scripts/build-windows.ps1` and the official `php/php-windows-builder` pinned at commit `5f63433`
  (PHP SDK 2.8.4): PHP 8.2–8.5 on GitHub's `windows-2022` runners (Visual Studio 2022; MSVC 14.29 for
  VS16, 14.44 for VS17), PHP 8.6 on `windows-2025` (Visual Studio 2026; MSVC 14.52 for VS18), each
  against its php.net development pack and the OpenSSL the builder supplies (3.0.22 for 8.2–8.4, 3.5.9
  for 8.5, 4.0.3 for 8.6). Flags from `config.w32`: `/guard:cf`, `/DYNAMICBASE`, `/HIGHENTROPYVA`,
  `/NXCOMPAT`, `/CETCOMPAT`. Each DLL then passed `tests/test_native.py` in the same job against the
  official PHP of its version and thread safety, with an identity made for the job: 966 passed, 76 skipped, 0 failed on each.
  Each DLL was then checked here: its attestation and the hash the job listed, `get_module` as its only export, the version 1.2.0 and no build-machine path inside, and DYNAMICBASE, HIGHENTROPYVA, NXCOMPAT and CFG set in its PE header. The TS DLLs are source-only (the bytecode layer is NTS-only, ENV-2026-03); the
  builder refuses a DLL that embeds a path of the build machine.
- **Earlier sets:** 1.1.1 by the same CI (`windows-2022`, 966 passed, 76 skipped, 0 failed each);
  1.1.0 and earlier built natively on Windows 11 with the same script (964 passed, 77 skipped, 0 failed
  on all eight), where a small app packed as source and as bytecode, and real Laravel 13.40 and
  Symfony 8.1 apps (bytecode), gave byte-identical responses to the cleartext apps, and the
  deserializer's SEH crash guard was exercised with test-only builds (BC-1). Details: `TEST-STATUS.md`.

**macOS on Apple silicon**

- **Requirements:** macOS 13 or newer on Apple silicon (arm64) and an NTS PHP of that minor version
  (Homebrew's `php`, or one built from the php.net source); **nothing else**: OpenSSL 3.5.9 is linked
  into each loader, so Homebrew's `openssl@3` is not needed. Not for Intel Macs or a ZTS PHP (build it:
  [docs/PLATAFORMAS.md](../docs/PLATAFORMAS.md)). Install: [MANUAL](../docs/MANUAL.md) §12, or
  `pie install miguelenred/envelock`.
- **How they were built (2026-11-29, for 1.2.0):** by `release.yml` on GitHub's `macos-15` runners with
  Xcode's clang and `MACOSX_DEPLOYMENT_TARGET=13.0`: `scripts/build-unix.sh` with
  `ENVELOCK_OPENSSL_STATIC` (OpenSSL 3.5.9 from its release tarball, SHA-256 checked) against PHP
  8.2.36, 8.3.37, 8.4.28, 8.5.13 and 8.6.0 built from the php.net tarballs. The script refuses a module
  that links an external OpenSSL (checked with `otool -L`) or exports anything but `get_module`.
- **How they were tested:** in the same job, `tests/test_native.py` against each built loader, with an
  identity made for the job: 983 passed, 59 skipped, 0 failed on each. **Tested by CI only**: the authors have not run them on a
  real Mac.
- **Not notarized.** They carry the linker's ad-hoc signature only. `pie install` downloads a loader
  without the quarantine flag; a copy downloaded with a browser carries it, and Gatekeeper refuses to
  load it until the flag is removed — check its hash first:
  [docs/PLATAFORMAS.md](../docs/PLATAFORMAS.md#signing-quarantine-and-the-gatekeeper-exception).

## Assistant executables (`assistant/`)

| File | System |
|---|---|
| `assistant/linux-x86_64/envelock-assistant` | Linux x86-64, glibc 2.28+ (measured over everything it bundles), with a desktop session; from the system it needs only glibc and `libxcb.so.1` (present on any X11/XWayland desktop) |
| `assistant/windows-x64/envelock-assistant.exe` | Windows 10/11 x64 |

Self-contained (Python, Tkinter and cryptography inside), built with PyInstaller 6.22.3 from
`gui/envelock-assistant.spec`, PyInstaller itself installed only from its hash lock
(`scripts/pyinstaller-<OS>-<arch>.lock`; docs/BUILDING.md §5). On Linux make the file executable
(`chmod +x`) if your copy lost the bit; on Windows double-click it; on macOS open the app (it is not
notarized: the first time, right-click → *Open*, or remove the quarantine flag as in
[docs/PLATAFORMAS.md](../docs/PLATAFORMAS.md#signing-quarantine-and-the-gatekeeper-exception)). Usage:
[docs/ASSISTANT.md](../docs/ASSISTANT.md). The three (with the macOS app below) were built on 2026-11-29 from the 1.2.0 source
(commit `3796216`); the encoder, the actions layer and the vendored PHP parser each carries are
byte-identical to that source.

- **Windows:** built natively on Windows 11 x64 with the python.org CPython 3.12.10, PyInstaller 6.22.3
  and cryptography 50.0.2 (the exe bundles its Visual C++ runtime). It passed `--selftest` and `--e2e`
  (keys, encryption, the PHP download path, and the vendored PHP parser run by the official PHP 8.3);
  none of its 1594 bundled entries carries a path of the build machine.
- **Linux:** built on AlmaLinux 8.10 (glibc 2.28) under WSL1 with its CPython 3.12.15 and Tk 8.6, in a
  fresh virtual environment, so it runs on the same systems as the portable loaders: over its 67 bundled
  ELF files it needs GLIBC_2.28 at most, and from the system only glibc (`libc`, `libm`, `libdl`,
  `libpthread`, `libutil`, the dynamic loader) and `libxcb.so.1`. It passed `--selftest` (under a virtual
  X display) and `--e2e` with PHP 8.4; no bundled file carries the build folder.
- **macOS** (not in this folder: a GitHub Release asset, `envelock-assistant-1.2.0-macos-arm64.zip`,
  `Envelock Assistant.app` zipped with `ditto`; open the zip in Finder): built by `release.yml` (job
  `assistant-macos`, run 46318816852) on GitHub's `macos-15` runners with CPython 3.12 and
  `MACOSX_DEPLOYMENT_TARGET=13.0`, and started once with `--selftest` there; attested like the loaders. Not signed with a developer identity nor notarized; **tested by CI
  only**.

## Python libraries (`python-wheels/`)

Official wheels from PyPI, unmodified; their hashes are the ones pinned in `requirements.lock`.

| Folder | System | Contents |
|---|---|---|
| `win_amd64/` | Windows x64 | cryptography 50.0.2, cffi 2.1.1, pycparser 3.11/3.12, typing_extensions 4.16.0 |
| `linux_x86_64/` | Linux x86-64 (glibc 2.28+) | same |
| `linux_aarch64/` | Linux ARM64 (glibc 2.28+) | same |
| `macos_arm64/` | macOS 11+ on Apple silicon | same |

Each folder covers Python 3.10 to 3.14 (pycparser 3.11 and typing_extensions are the ones Python 3.10 needs). They were downloaded with `scripts/fetch_wheels.py`. Install without network:

```bash
python -m pip install --no-index --find-links prebuilt/python-wheels/linux_x86_64 cryptography==50.0.2
```

The cryptography wheels bundle OpenSSL 4.0.3 (statically linked). There is **no official
cryptography 50.0.2 wheel for Intel Macs (macOS x86-64)**: there, compile it from `third_party/`
(BUILDING §4). Tested here: the Windows and Linux x86-64 folders install offline and run
the encoder (Windows under Wine), and the Linux ARM64 ones run inside the portable Python under
emulation (qemu); macOS was not run.

## Portable Python (`python/`)

A complete Python 3.13.15 per system, with cryptography 50.0.2, cffi 2.1.1 and pycparser 3.12
already installed (from `python-wheels/`), so the commands work right after cloning. The launchers
at the repository root pick the right one:

```bash
./envelock new-project                    # Linux x86-64 / ARM64 (glibc), macOS Apple silicon
```

```bat
envelock new-project                      &rem Windows x64
```

They run `encoder/envelock.py` with `-E -s` (ignoring `PYTHON*` variables and the user's own
site-packages), so only the bundled libraries are used. The same Python also runs the assistant
from source, Tkinter included: `prebuilt\python\windows-x64\pythonw.exe -E -s gui\envelock_gui.py`
(Windows) or `prebuilt/python/<system>/bin/python3.13 -E -s gui/envelock_gui.py`.

| Folder | System | Size |
|---|---|---|
| `python/windows-x64/` | Windows 10/11 x64 | 70 MB |
| `python/linux-x86_64/` | Linux x86-64, glibc 2.28+ (Python needs 2.17, cryptography 2.28) | 124 MB |
| `python/linux-arm64/` | Linux ARM64, glibc 2.28+ | 105 MB |
| `python/macos-arm64/` | macOS 11+ on Apple silicon | 78 MB |

No Intel-Mac build: cryptography 50.0.2 has no compiled form for it. musl-based Linux (Alpine) is
not covered either. On those systems install Python 3.10+ and the requirements (MANUAL §4).

**Origin.** The official "standalone" CPython builds (python-build-standalone, release
20260924, `install_only_stripped` variants), checked against the SHA-256 list published with that
release:

| Archive | SHA-256 |
|---|---|
| `cpython-3.13.15+20260924-x86_64-pc-windows-msvc-install_only_stripped.tar.gz` | `e42fa944748a50e9ff481cbb817ef8a6e3da6fbcf0cf6f29b554e1acb8c7384d` |
| `cpython-3.13.15+20260924-x86_64-unknown-linux-gnu-install_only_stripped.tar.gz` | `d0b640eed27fbdd6f5f2bd33444aee53df2c8863f8b2a96f4094717411e3de9c` |
| `cpython-3.13.15+20260924-aarch64-unknown-linux-gnu-install_only_stripped.tar.gz` | `5ad58156cbec94e5643c13caa792e92df72a23f33d3a6425d4cbff5c4b7a040c` |
| `cpython-3.13.15+20260924-aarch64-apple-darwin-install_only_stripped.tar.gz` | `064afb7c2fc0bbf511d886288adf98696af5105e36c138cdf2c199c0146fcf68` |

**Changes made for Envelock:** cryptography, cffi and pycparser installed into its
site-packages (offline, from `python-wheels/`, without compiled caches; the stray
`site-packages/bin/cffi-gen-src` script that such an install leaves removed); the license texts of
the bundled libraries added in `licenses/`; on Linux and macOS the
convenience aliases that were symbolic links (`bin/python3`, `bin/python`, `bin/python3-config`,
`bin/pydoc3`, `bin/idle3`, `lib/libpython3.13.so`, man-page and pkg-config aliases) removed and
the terminal-database links (`share/terminfo`) replaced by copies, because symbolic links do not
survive git on Windows; the bundled `__pycache__` folders removed (Python writes them again when
it runs; git ignores them); in `idlelib/News3.txt` (IDLE's change log), the name of an AI coding
product replaced by a generic description, as in `third_party/` (Envelock's publication policy).

**Libraries inside it, and where to get their source.** Each folder carries their license texts in
`licenses/` (copied from the matching full build of the same release, also checked against its
published hash). Versions and source archives are those of the build project's download list
for release 20260924 (`pythonbuild/downloads.json` at that tag); the OpenSSL, SQLite, Tcl/Tk,
zlib, expat and mpdecimal versions were also confirmed by running each Python. The Windows build takes
several of them from CPython's own Windows dependency builds; there the libffi, bzip2 and xz
versions were not confirmed.

| Library | Version | License (in `licenses/`) | Official source |
|---|---|---|---|
| OpenSSL | 3.5.8 | `LICENSE.openssl-3.txt` | github.com/openssl/openssl/releases/download/openssl-3.5.8/openssl-3.5.8.tar.gz |
| SQLite | 3.53.1 | `LICENSE.sqlite.txt` | www.sqlite.org/2026/sqlite-autoconf-3530100.tar.gz |
| zlib | 1.3.2 | `LICENSE.zlib.txt` | github.com/madler/zlib/releases/download/v1.3.2/zlib-1.3.2.tar.gz |
| bzip2 | 1.0.8 | `LICENSE.bzip2.txt` | sourceware.org/pub/bzip2/bzip2-1.0.8.tar.gz |
| xz (liblzma) | 5.8.4 | `LICENSE.liblzma.txt` | github.com/tukaani-project/xz/releases/download/v5.8.4/xz-5.8.4.tar.gz |
| expat | 2.8.5 (Windows: 2.8.2) | `LICENSE.expat.txt` | github.com/libexpat/libexpat/releases |
| libffi | 3.4.8 | `LICENSE.libffi.txt` | github.com/libffi/libffi/releases/download/v3.4.8/libffi-3.4.8.tar.gz |
| mpdecimal | 4.0.0 | `LICENSE.mpdecimal.txt` | www.bytereef.org/mpdecimal/ |
| Tcl/Tk | 9.0.4 (Windows: 8.6.15) | `LICENSE.tcl.txt` | prdownloads.sourceforge.net/tcl/ (tcl9.0.4-src, tk9.0.4-src) |
| Linux/macOS only: ncurses | 6.5 | `LICENSE.ncurses.txt` | invisible-island.net/ncurses/ |
| Linux/macOS only: libedit | 20240808-3.1 | `LICENSE.libedit.txt` | thrysoee.dk/editline/libedit-20240808-3.1.tar.gz |
| Linux/macOS only: libuuid | 1.0.3 | `LICENSE.libuuid.txt` | sourceforge.net/projects/libuuid/ |
| Linux/macOS only: Berkeley DB | 6.0.19 | `LICENSE.bdb.txt` | ftp.osuosl.org/pub/blfs/conglomeration/db/db-6.0.19.tar.gz |
| Linux only (for Tk): libX11, libXau, libxcb | 1.8.13, 1.0.12, 1.17.0 | `LICENSE.libX11.txt`, `LICENSE.libXau.txt`, `LICENSE.libxcb.txt` | www.x.org/releases/individual/lib/, xcb.freedesktop.org/dist/ |

Berkeley DB is used only by Python's `dbm` module (`_dbm`, which Envelock does not use); its
license asks that its source and that of the software using it be obtainable: Berkeley DB's from
the link above, CPython's in `third_party/cpython-3.13.15/`. The Windows build also contains
Microsoft's Visual C++ runtime (`vcruntime140.dll`, `vcruntime140_1.dll`), redistributable under
Microsoft's terms. It includes pip, whose bundled libraries keep their licenses in
`site-packages/pip-*.dist-info/licenses/`. The build scripts are in the build project's repository
(github.com/astral-sh/python-build-standalone, tag 20260924).

**Tested here:** Linux x86-64 (`./envelock`: keys, encryption and identity file, then the
protected file run by the loader in `loader/`); Windows x64 under Wine (`envelock.cmd`, and the
assistant's `--selftest` with this Python) and natively on Windows 11 (2026-11-10: `envelock.cmd
new-project`, and the bundled Python reports 3.13.15 with cryptography 50.0.2 and OpenSSL 3.5.8);
Linux ARM64 under qemu (keys and encryption). macOS was not run.
