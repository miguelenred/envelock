# Deploying with Docker

**English** · [Español](es/DOCKER.md)

The project publishes a ready-made image, `ghcr.io/miguelenred/envelock`: the official PHP CLI image
with the Envelock loader already installed and enabled, and **no keys**. You give it your server's
identity file and your encrypted package; there is nothing else to configure. This guide covers the
image, how to choose its PHP version, and how to build your own image for a web server. The details
of what a server needs are in [HOSTING.md](HOSTING.md) §4.2.

## 1. In three steps

1. **Encrypt your project** (the assistant, or `pack`; see [QUICKSTART.md](QUICKSTART.md)) for the
   server's key, and create the server's identity file (`export-identity`, or the assistant's
   *Server identity* tab). Keep that file secret.
2. **Choose the image for your PHP version** (section 2).
3. **Run it** with the identity file mounted at `/run/secrets/envelock-identity`:

   ```bash
   docker run --rm --tmpfs /run/envelock \
     -v "$PWD/private/identity.bin:/run/secrets/envelock-identity:ro" \
     -v "$PWD/release/cliente-001/proyecto-a:/app:ro" \
     ghcr.io/miguelenred/envelock:1.2.0-php8.4 php /app/index.php
   ```

   `--tmpfs /run/envelock` is optional but recommended: it is where the entrypoint keeps its copy of the
   identity, in memory only this container sees (section 5).

Without a command the container prints the loader's status: `Trust store => loaded` means the
identity is in, `not configured` that it did not find one.

## 2. Choosing the PHP version

There is one image per PHP version, and you choose it with the **tag**, the part after the colon.
Use the version your project needs: the `"php"` requirement of its `composer.json`, or the PHP of
the server it was written for.

| Image | PHP |
|---|---|
| `ghcr.io/miguelenred/envelock:<version>-php8.2` | 8.2 |
| `ghcr.io/miguelenred/envelock:<version>-php8.3` (also `:<version>` and `:latest`) | 8.3 |
| `ghcr.io/miguelenred/envelock:<version>-php8.4` | 8.4 |
| `ghcr.io/miguelenred/envelock:<version>-php8.5` | 8.5 |
| `ghcr.io/miguelenred/envelock:<version>-php8.6` | 8.6 |

Each version also has a **PHP-FPM** image, `<version>-php8.x-fpm` (for example `1.3.0-php8.4-fpm`), from
the release after 1.2.0: built on the official `php:8.x-fpm-bookworm` image, with its own pool
configuration (the master starts as root and reads the identity once, the workers run as `www-data`,
listening on port 9000). PHP 8.6's official FPM image is thread-safe, so `-php8.6-fpm` carries the
thread-safe loader.

`<version>` is the Envelock release, for example `1.2.0`. Each image follows the latest patch of its
PHP version at the time of the release (for example 8.4.28). They are built on the official
`php:8.x-cli-bookworm` images, except 8.6 on `php:8.6-nts-bookworm`: from PHP 8.6 the official images are
thread-safe (ZTS) by default and only the `-nts` tags are not, and the loader in these images is the
non-thread-safe one. Check what you got:

```bash
docker run --rm ghcr.io/miguelenred/envelock:1.2.0-php8.4 php -v
```

The same name goes everywhere: in `docker run`, in Compose's `image:` and in a `FROM` line.

- **Source packages** (the default) run on any of them that meets your code's own requirement.
- **Bytecode packages** (`--bytecode`) are tied to the exact PHP build that compiled them: the loader
  refuses them on any other build. Pin the exact tag and pack with that same PHP.
- `:latest` is the PHP 8.3 image of the newest stable release; it never moves for a prerelease or for
  an older version rebuilt later. Pin a version tag in production.
- The per-version tags are published from 1.2.0; 1.1.2 exists only for PHP 8.3 (`:1.1.2`).

## 3. Docker Compose

The identity file goes in as a secret; the built-in PHP server is enough to try a site:

```yaml
services:
  app:
    image: ghcr.io/miguelenred/envelock:1.2.0-php8.4
    command: ["php", "-S", "0.0.0.0:8080", "-t", "/app"]
    ports: ["8080:8080"]
    volumes: ["./release/cliente-001/proyecto-a:/app:ro"]
    tmpfs: ["/run/envelock"]
    secrets: [envelock-identity]
secrets:
  envelock-identity:
    file: ./private/identity.bin
```

## 4. Kubernetes

Create a Secret with a key named `envelock-identity`:

```bash
kubectl create secret generic envelock --from-file=envelock-identity=identity.bin
```

Mount that key alone at `/run/secrets/envelock-identity` (with `subPath`: a Secret volume mounted on the
whole `/run/secrets` folder hides the service-account token Kubernetes mounts under
`/run/secrets/kubernetes.io`, and the pod does not start), and give the container a memory volume of its
own at `/run/envelock` for the copy:

```yaml
    spec:
      containers:
        - name: app
          image: ghcr.io/miguelenred/envelock:1.2.0-php8.4
          args: ["php", "-S", "0.0.0.0:8080", "-t", "/app"]
          volumeMounts:
            - { name: envelock, mountPath: /run/secrets/envelock-identity, subPath: envelock-identity, readOnly: true }
            - { name: envelock-private, mountPath: /run/envelock }
      volumes:
        - name: envelock
          secret: { secretName: envelock, defaultMode: 0400 }
        - name: envelock-private
          emptyDir: { medium: Memory, sizeLimit: 1Mi }
```

- Use `args:`, not `command:`: `command:` replaces the image's entrypoint, which installs the identity.
- A pod that does not run as root needs to read the secret: set `securityContext.fsGroup` (and
  `defaultMode: 0440`), or the entrypoint stops with "is not a readable file".
- Mount `envelock-private` in this container only: every container of a pod shares `/dev/shm`, which is
  where the copy goes otherwise.

## 5. How the identity is installed

The loader refuses an identity file that is a symbolic link, that is not owned by the user starting
PHP, or that others can read ([HOSTING.md](HOSTING.md) §3.2). A bind mount keeps your host's owner and
mode, and Kubernetes presents each secret key as a symbolic link, so the image's entrypoint does not
use the mounted file directly: it **copies** it into a private in-memory folder, `envelock-<uid>`,
owned by the user the container runs as (folder `0700`, file `0400`), and points PHP at the copy. The
folder is made inside:

1. `ENVELOCK_PRIVATE_DIR`, if you set it (an absolute path of letters, digits and `/ . _ -`);
2. else `/run/envelock`, when a tmpfs is mounted there (`--tmpfs /run/envelock`, Compose's `tmpfs:`,
   a Kubernetes `emptyDir` of medium `Memory`): memory no other container sees;
3. else `/dev/shm`, with a note in the log: containers that share this one's IPC namespace (every
   container of a Kubernetes pod, `--ipc=host` or `--ipc=shareable`) can read it there when they run as
   the same user.

**Without the copy, from your own image:** `envelock.identity_follow_symlinks = 1` lets the loader read
a Kubernetes secret where it is mounted (`identity.bin -> ..data/identity.bin`), provided the file the
links lead to is **owned by root** and `0400`/`0600`. That fits a PHP-FPM master that starts as root
and a secret with `defaultMode: 0400` (secret files are root's). A pod that runs PHP as a non-root
user gets the secret group-readable (`fsGroup`), which the loader refuses with or without the
directive: keep using the copy above, or an init container that copies it with the right owner.

- `docker exec <container> php …` finds it too when the container runs as root (the default). With
  `--user`, set `ENVELOCK_IDENTITY_PATH` for those processes yourself, or start them through
  `envelock-entrypoint`.
- Without the secret nothing is configured: plain PHP runs as usual and protected files are refused
  ("no identity configured").
- Another secret path: `ENVELOCK_IDENTITY_SECRET` (the container stops if that file is not there). A
  file you have already placed correctly (a regular file owned by the container's user, mode `0600` or
  stricter): `ENVELOCK_IDENTITY_PATH`, used as it is.
- OPcache does not cache `php` command-line scripts in these images (`opcache.enable_cli=0`). PHP 8.5
  and 8.6 always load OPcache, though, and the built-in server (`php -S`) is not the command line: on
  the `-php8.5` and `-php8.6` images start it with `php -d opcache.enable=0 -S …`. For a web server
  with OPcache, configure it as in [HOSTING.md](HOSTING.md) §3.3.

**PHP settings in the image** (from the release after 1.2.0), in `conf.d/40-envelock-defaults.ini`:
`enable_dl = Off` and `ffi.enable = 0` (a `--no-ffi` package, which `recommend` turns on, refuses to
load while `dl()` or FFI can read memory, and PHP without a `php.ini` leaves `enable_dl` on), and
`opcache.enable = 0` with `opcache.enable_cli = 0` (OPcache would keep decrypted opcodes; PHP 8.5 and
later always load it). To use OPcache for the plain code of the same application, add an ini after it
with `opcache.enable = 1`, `envelock.allow_opcache = 1` and the protected tree in
`opcache.blacklist_filename` ([HOSTING.md](HOSTING.md)).

## 6. Your own image (PHP-FPM, Apache)

For PHP-FPM, the project publishes `-fpm` images (§2) from the release after 1.2.0. For Apache, or
to add your own extensions, build your own on the official `php:8.x-fpm` or `php:8.x-apache` image and
add the loader there, with PIE or with the
release's prebuilt loader: [HOSTING.md](HOSTING.md) §4.2 has both Dockerfiles (from PHP 8.6 the
official `fpm` and `apache` tags are thread-safe, so the prebuilt non-thread-safe loader does not fit
them: see the same section). The identity file then goes in the same way (a secret; owned by root,
mode `0600`, because the FPM master and Apache start as root).

## 7. Checking the image

Each image is built from its release's own tag, on a base image pinned by digest; the loader in it is
checked against the SHA-256 of the release asset, whose GitHub attestation the build verified as made by
the release workflow for that tag; each image is smoke-tested before it is pushed; and the image itself
carries a build-provenance attestation:

```bash
gh attestation verify oci://ghcr.io/miguelenred/envelock:1.2.0-php8.4 --repo miguelenred/envelock \
  --signer-workflow miguelenred/envelock/.github/workflows/docker.yml --deny-self-hosted-runners
```

The 1.2.0 images were built by a by-hand run of `docker.yml` from `main`, using the 1.2.0 tag's
sources, so their attestation names `refs/heads/main`: do not add `--source-ref`.
