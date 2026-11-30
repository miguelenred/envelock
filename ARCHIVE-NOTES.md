# About this source archive

**English** · [Español](docs/es/ARCHIVE-NOTES.md)

First-party source tree of Envelock 1.2.0, ready to push to a Git host; it passes the release guard
(`python scripts/check_release.py --require-complete`). `third_party/` carries only the vendored
`php-parser` here (its `SHA256SUMS` lists just those files), and `prebuilt/` only its README: the
upstream sources (CPython, OpenSSL, cryptography, cffi, …), the prebuilt loaders and assistants, the
portable Pythons and the offline wheels ship in the complete archive, or are rebuilt/fetched as
`docs/BUILDING.md` explains. Linux, Windows and macOS (PHP 8.2–8.6) build the full loader including
the bytecode layer (NTS builds; thread-safe builds run source packages only); the release workflow builds and tests every prebuilt loader, macOS's included. The loader can also be installed with PIE
(`composer.json`, `docs/HOSTING.md` §4.1). See `TEST-STATUS.md`, `docs/PLATAFORMAS.md` and
`docs/AUDITORIA.md`. This is Envelock's **1.2.0** source tree (PHP 8.6, a per-user store of keys and projects with an optional master password and backups, faster protected files, and the fixes of the internal audit of 2026-11-29), published on 2026-11-30 (tag `1.2.0`); the first release, 1.0.0, was published on 2026-11-12 at
<https://github.com/miguelenred/envelock>.
