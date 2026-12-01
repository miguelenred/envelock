# Envelock technical overview

**English** · [Español](es/TECHNICAL.md)

A condensed, developer-facing summary of how Envelock works end to end. It links to the
deep references for the exact byte layouts, the full threat model and the per-command detail:
[FORMATO.md](FORMATO.md) (binary format and cryptography), [SEGURIDAD.md](SEGURIDAD.md)
(security model and limits), [MANUAL.md](MANUAL.md) (complete usage), [HOSTING.md](HOSTING.md)
(server requirements) and [RENDIMIENTO.md](RENDIMIENTO.md) (performance). Project page:
<https://miguelenred.es/envelock>.

## 1. In one paragraph

Envelock keeps your PHP out of readable text. On the developer's machine an **encoder** (a Python
CLI) turns a source tree into **encrypted, signed containers**. On the client's server a **generic
native loader** (a PHP extension) verifies each container's signature, recovers the project key with
the server's own private key, authenticates the content and compiles it **in memory**, so the
original `.php` never exists in clear on disk. The loader embeds no secrets: the same binary serves
every customer, and the private keys live only in a secret per-server identity file.

## 2. The two sides

```text
DEVELOPER'S PRIVATE MACHINE                 CLIENT'S SERVER
---------------------------                 ----------------
encoder (encoder/envelock.py)               PHP 8.2-8.6 + GENERIC loader (extension)
  signing identity (Ed25519)                identity file (secret):
  recipient public key (X25519)               x25519_private + trusted signer(s)
  original source tree                              |
        |                                           v
        |  pack                              verify Ed25519 signature
        v                                    locate the matching recipient entry
  encrypted + signed containers  ----ship--> X25519 + HKDF  ->  content key
  (ENVLK02 v2)                               authenticate + decrypt source in place
                                             compile with PHP's own compiler, run
```

- **Encoder side** — `encoder/envelock.py`, a pure-Python CLI (its only runtime dependency is
  `cryptography`; the source-transformation options also shell out to a PHP 8 CLI, whose `tokenizer`
  lets them edit code without misparsing it). It never runs on the client server.
- **Loader side** — a compiled PHP extension (`envelock.so` / `php_envelock.dll`), one build per PHP
  minor / OS / CPU / thread-safety. It is **generic**: no keys inside, so one binary serves any
  identity. See [MANUAL.md §8-9](MANUAL.md#8-build-loaders) and [PLATAFORMAS.md](PLATAFORMAS.md).

## 3. Identities and objects

- **Owner (signer).** An Ed25519 key pair that **signs** every package. Its private half never leaves
  the developer's machine. `developer_id = SHA256(primary public key)` names it in a trust store. An
  optional **recovery** key (a second Ed25519 signer) can be promoted to primary without recompiling
  loaders or touching servers.
- **Recipient.** An X25519 key pair. Its **public** half is used to package; its **private** half
  lives in the server's identity file. It is a logical identity, not a lock to one machine. Encrypting
  for your own key is "personal mode".
- **Project.** A stable UUID for one application; independent of its folder name or location.
- **Release.** A fresh UUID and a fresh content key on every `pack` run; all files in that run share
  the key but use distinct per-file nonces.
- **File.** A security stub + an authenticated header + encrypted payload + a GCM tag + an Ed25519
  signature. It is self-contained: it carries its own IDs and its wrapped key, and needs no external
  service or licence file.
- **Server identity file.** A secret binary that binds one or more recipient **private** keys to the
  per-installation **trust store** of trusted signers. Pointed to by `envelock.identity` in `php.ini`
  (a `PHP_INI_SYSTEM` directive, read once at startup). Never distributed. Exact layout in
  [FORMATO.md](FORMATO.md#server-identity-file).
- **Developer store** (optional, developer side only; the loader never reads it). A per-user SQLite
  file holding keys and projects (UUID, folders, keys, every pack option, release history). Without a
  master password each private key keeps its own scrypt + AES-256-GCM envelope. With one, a random
  data key seals every row with AES-256-GCM (AAD: store id, table, row id), an HMAC under it covers
  the whole row set and the two slots' public keys, and it is wrapped to two **slots**: the master
  password and a 125-bit recovery code, each an X25519 key pair derived from scrypt(secret), so a new
  data key can be wrapped to the slot that is not changing without its secret. Changing either secret
  replaces the data key and re-encrypts every row. Backups re-encrypt the whole file under their own
  scrypt password. Details: [MANUAL.md](MANUAL.md) §7.1.

## 4. The encoder flow

The typical lifecycle (full detail in [MANUAL.md §6-7](MANUAL.md#6-create-owner-and-recipients)):

1. `init-owner` — create the Ed25519 signing identity, with a recovery key by default (`--no-recovery` omits it).
2. `init-recipient` — create a recipient's X25519 pair; `export-public` extracts its public key (all
   the owner needs to package).
3. `new-project` — mint a project UUID.
4. `pack` — encrypt and sign a source tree for one or more recipients into a new output folder.
5. `export-identity` / `server-install` — build the secret per-server identity file for the client.

With the store, `store add-owner` / `store add-recipient`, `project new` and `project pack` do steps
1–4 with stored keys and options ([MANUAL.md](MANUAL.md) §7.1).

Private configurations (`*.enc.json`) are **encrypted at rest by default** with a password via
scrypt (`N=131072, r=8, p=1`) + AES-256-GCM; `--no-encrypt` exists only for throw-away test material
and prints a warning.

**`pack` by default** encrypts `.php`, `.phtml`, `.inc`, `.php8` (case-insensitive) and copies
nothing else unless an `--asset` pattern authorises it; it refuses to copy files that look like
secrets (`.env*`, credential files, keys) even when an asset glob would match. Each file records its
relative path inside the package (signed), so files cannot be renamed or swapped, while the whole
package can be moved.

### Protection modes (mutually exclusive where noted)

- **Encrypted source (default).** The payload is the original PHP source, decrypted in memory and
  handed to PHP's normal compiler.
- **Bytecode (`--bytecode`, objective O1).** The payload is a precompiled `zend_op_array` image
  (serialized with OPcache-derived persistence code), so the server never compiles PHP for that file
  and no decrypted source sits in the process. It is bound to the exact PHP **build** and to the
  **deploy path** (`--deploy-root`), both enforced fail-closed. Incompatible with the string vault.
  Thread-safe (ZTS/TS) loaders run it too from the release after 1.2.0: the deserializer's state is
  per thread (`ZEND_TLS`), the crash guard's jump buffer and signal stack are per thread behind an
  initial-exec TLS pointer, and the SIGSEGV/SIGBUS/SIGFPE/SIGILL handlers are installed once and chain
  to the previous ones for faults that are not the guard's. The image must come from a thread-safe CLI
  of the same build (the build id says TS), and the emitter runs only in the CLI SAPI there.
- **String-literal vault (`--vault-strings`, objective O7).** Runtime string literals are moved out of
  the compiled code into a per-file table the loader resolves on demand (`\__envelock_lit(idx)`); since
  O7 that table is **encrypted at rest** inside the container and each literal is decrypted only when
  read, then wiped at end of request.

Optional source transforms (all need the PHP 8 CLI, all are opt-in, and the risky ones say **test the
package**): `--strip-comments`, `--compact`, `--encode-strings`, `--obfuscate` (locals) and the
higher-risk name/flow passes. Container-level policies a package can carry: `--include-protection`,
`--no-prepend`, `--no-ffi`, `--sealed`, a signed manifest for `verify` (`--manifest`), the signed
runtime manifest (written by default; `--no-manifest` opts out), and a `--serial` checked against
the server's rollback minimum. See
[MANUAL.md §7 and §14](MANUAL.md#7-create-and-encrypt-projects).

## 5. The container (ENVLK02 v2)

`MAGIC = b"ENVLK02\0"`, `FORMAT_VERSION = 2`. Endianness- and pointer-size-independent; identical on
Windows, Linux and macOS. Byte layout (full table in [FORMATO.md](FORMATO.md#byte-layout)):

```text
fixed PHP stub | 70-byte header | relative path | recipient table (N x 124) | ciphertext | GCM tag 16 | Ed25519 signature 64
```

The stub makes a loader-less server **fail closed** (`http_response_code(500); exit(1)`) and uses
`__halt_compiler()` to stop the parser — the source is **not** rewritten into an `eval()`-based script.

**Cryptography.** The content key is **wrapped per recipient** so nobody can decrypt without the
recipient's X25519 private key:

```text
secret      = X25519(ephemeral_private, recipient_public)
wrap_key    = HKDF-SHA256(secret, info = version|project|release|ephemeral_pub|recipient_pub)
wrapped_key = AES-256-GCM(wrap_key, content_key)        # one entry per recipient
payload     = AES-256-GCM(content_key, source, AAD = stub|header|path|table)
signature   = Ed25519(owner_private, stub|header|path|table|payload)
```

The `info` binds each wrapping to version, project, release, ephemeral and recipient, so an entry
cannot be reused elsewhere. A new content key is used per `pack` run, with counter nonces that cannot
collide. The v2 loader accepts **only** `ENVLK02` version 2 and rejects the weaker v1 — and because
the magic and version sit inside the signed region, they cannot be downgraded without breaking the
signature.

## 6. The loader (runtime) validation order

The loader hooks PHP's file-open path and, **before any key operation or decryption**:

1. Detect the stub; refuse if a debugging extension is loaded (unless `envelock.allow_debuggers=1`).
2. Check magic, version, known flags, path length, recipient count, size and exact length.
3. **Verify the Ed25519 signature** (magic, version, flags, path and serial are all signed).
4. Apply policy still before decrypting: rollback minimum, path binding, one project/release per
   package folder per request, and the package's flags.
5. Locate this installation's recipient entry by X25519 public key (constant-time), derive the wrap
   key (HKDF) and unwrap the content key.
6. Authenticate and decrypt the source **in place**, in the buffer Zend already read the file into.
7. Compile that same handle with PHP's own compiler, then clear the buffer.

Every check is **fail-closed**. The Ed25519 signature is the trust boundary (same posture as OPcache's
own `file_cache`); on top of it, the bytecode deserializer additionally treats a signed image as
hostile and validates every jump target, with a fuzzing-driven ownership map and a crash-safety guard
(details in [FORMATO.md](FORMATO.md#byte-layout), "Bytecode payload"). Trust is **global per
installation**: a package runs if it is addressed to any of the host's recipient keys **and** signed by
any trusted developer. After changing the identity file, PHP must be **restarted** (it is read once at
startup).

## 7. What it protects — and what it does not

Envelock stops the distributed files from being read as source, and stops the public engine or another
developer's keys from decrypting packages meant for other recipients — subject to the cryptographic
assumptions and a correct implementation. It is **not** a compiler to machine code and gives no
absolute security against the machine's own operator: whoever can read the server identity file, debug
the PHP process or dump memory after decryption can reach the code. Encryption complements isolation
(process separation, file permissions); it does not replace it. The complete threat model is in
[SEGURIDAD.md](SEGURIDAD.md).

## 8. Performance notes

Per-worker caches (verified signatures, unwrapped packages, derived keys) mean the asymmetric cost
(Ed25519 + X25519 KEM + AES-GCM) is paid once per worker, not per request. The digest that keys the
per-worker verified cache is SHA-256 on CPUs with SHA instructions and BLAKE3 otherwise (the
official C implementation, vendored in `extension/third_party/blake3/`); `envelock.cache_digest`
(`auto`, `sha256`, `blake3`, `blake2b`) forces one. For packages with the runtime manifest (the
default) on a single-developer host, `envelock.manifest_fastpath` (on by default) lets the package's
one signed manifest stand in for every file's first-load signature verify (~5x faster first
request), and is fail-closed. The manifest's entries are SHA-256; with a BLAKE3 cache digest the
loader seeds from `envelock-manifest-blake3.bin` instead, a list of every file's BLAKE3 that the
manifest itself lists (so its signature covers it), and a file's first load needs one digest, not two. Security prevails over speed: a resident-worker SAPI is fastest but keeps the
decrypted program resident. Measured figures and trade-offs are in [RENDIMIENTO.md](RENDIMIENTO.md).

## 9. Where to go next

| Topic | Document |
|---|---|
| Encrypt a project step by step | [QUICKSTART.md](QUICKSTART.md) |
| Full usage, install, update, rotate keys | [MANUAL.md](MANUAL.md) |
| Binary format and cryptography (exact bytes) | [FORMATO.md](FORMATO.md) |
| Security model, threat model and limits | [SEGURIDAD.md](SEGURIDAD.md) |
| Server requirements, php.ini, hosting | [HOSTING.md](HOSTING.md) |
| Deploy with Docker (ready-made images) | [DOCKER.md](DOCKER.md) |
| The graphical assistant, tab by tab | [ASSISTANT.md](ASSISTANT.md) |
| Build loaders, libraries and the assistant | [BUILDING.md](BUILDING.md) · [PLATAFORMAS.md](PLATAFORMAS.md) |
| Performance and deployment trade-offs | [RENDIMIENTO.md](RENDIMIENTO.md) |
| Reviews, findings and fixes | [AUDITORIA.md](AUDITORIA.md) |

---

Envelock — PHP source protection. Project page: <https://miguelenred.es/envelock> (Apache-2.0).
