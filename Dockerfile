# Envelock loader on PHP 8.2-8.6, ready to run protected code. The loader is the official prebuilt
# release binary (built on glibc 2.28 with OpenSSL 3 linked in, so it loads on this image's newer
# glibc with no system OpenSSL), already enabled. This image ships NO keys: it is a generic loader.
# To run protected code, mount your server identity file as /run/secrets/envelock-identity (a Docker,
# Compose or Kubernetes secret, or a bind mount); nothing else to configure:
#
#   docker run --rm -v "$PWD/identity.bin:/run/secrets/envelock-identity:ro" \
#     -v "$PWD/your-app:/app:ro" ghcr.io/miguelenred/envelock php /app/index.php
#
# The entrypoint (docker/envelock-entrypoint) copies it where the loader accepts it and points PHP
# at it; `docker run ... ghcr.io/miguelenred/envelock` alone prints the loader's status ("Trust store:
# loaded" once the identity is in). docs/DOCKER.md has Compose and Kubernetes examples.
#
# Build. The SHA-256 of the release asset is REQUIRED: the download is checked against it before it
# is unpacked (the published workflow takes it from an asset whose GitHub attestation it verified):
#   docker build --build-arg ENVELOCK_VERSION=1.2.0 \
#     --build-arg ENVELOCK_SHA256=<sha256 of php_envelock-1.2.0_php8.3-x86_64-linux-glibc-nts.zip> \
#     -t envelock .
# Another PHP: also pass PHP_VERSION (8.2, 8.4, 8.5, 8.6) and PHP_IMAGE, the matching
# php:<version>-cli-bookworm pinned by digest (the workflow's matrix lists them). A PHP that does not
# match PHP_VERSION stops the build.
# PHP-FPM: --target fpm with PHP_IMAGE set to the matching php:<version>-fpm-bookworm. The FPM master
# starts as root and reads the identity once; the pool's workers run as www-data, as in the official
# image. Without --target the command-line image is built, as before.
ARG PHP_IMAGE=php:8.3-cli-bookworm@sha256:ab657f49471efd8ec265ce14ee20a855e19aee3f3ed3c55910528dab9fa3ffd8

# Stage 1: fetch and check the release asset. curl and unzip stay in this stage; the published image
# has neither.
FROM ${PHP_IMAGE} AS fetch
ARG PHP_VERSION=8.3
ARG ENVELOCK_VERSION=1.2.0
ARG ENVELOCK_SHA256=
# nts or zts: the loader must match the base image's thread safety (PHP 8.6's official fpm and apache
# images are thread-safe); a mismatch stops the build.
ARG ENVELOCK_TS=nts
RUN set -eux; \
    case "${ENVELOCK_SHA256}" in \
      ""|*[!0-9a-f]*) echo "ENVELOCK_SHA256 (64 hex digits, the release asset's SHA-256) is required" >&2; exit 1 ;; \
    esac; \
    test "${#ENVELOCK_SHA256}" -eq 64; \
    test "$(php -r 'echo PHP_MAJOR_VERSION, ".", PHP_MINOR_VERSION;')" = "${PHP_VERSION}"; \
    test "$(php -r 'echo PHP_ZTS ? "zts" : "nts";')" = "${ENVELOCK_TS}"; \
    apt-get update; \
    apt-get install -y --no-install-recommends ca-certificates curl unzip; \
    rm -rf /var/lib/apt/lists/*; \
    asset="php_envelock-${ENVELOCK_VERSION}_php${PHP_VERSION}-x86_64-linux-glibc-${ENVELOCK_TS}.zip"; \
    url="https://github.com/miguelenred/envelock/releases/download/${ENVELOCK_VERSION}/${asset}"; \
    curl -fsSL "$url" -o /tmp/envelock.zip; \
    echo "${ENVELOCK_SHA256}  /tmp/envelock.zip" | sha256sum -c -; \
    mkdir -p /tmp/envelock /out; \
    unzip -o /tmp/envelock.zip -d /tmp/envelock; \
    so="$(find /tmp/envelock -name 'envelock.so' | head -1)"; \
    test -n "$so"; \
    cp "$so" /out/envelock.so

# Stage 2: the published image.
FROM ${PHP_IMAGE} AS loader
ARG PHP_VERSION=8.3
ARG ENVELOCK_VERSION=1.2.0
LABEL org.opencontainers.image.source="https://github.com/miguelenred/envelock" \
      org.opencontainers.image.description="PHP ${PHP_VERSION} with the Envelock loader (offline PHP source protection) preinstalled. Generic loader, no embedded keys: mount your identity file as /run/secrets/envelock-identity." \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="${ENVELOCK_VERSION}"
COPY --from=fetch /out/envelock.so /tmp/envelock.so
# The identity comes from the environment the entrypoint sets; unset, it is empty, which the loader
# reads as "not configured" (no warning, plain PHP unaffected). Single quotes: PHP, not the shell,
# expands ${ENVELOCK_IDENTITY_PATH} when it reads the file.
RUN set -eux; \
    test "$(php -r 'echo PHP_MAJOR_VERSION, ".", PHP_MINOR_VERSION;')" = "${PHP_VERSION}"; \
    install -m 0644 /tmp/envelock.so "$(php -r 'echo ini_get("extension_dir");')/envelock.so"; \
    rm -f /tmp/envelock.so; \
    docker-php-ext-enable envelock; \
    printf '%s\n' 'envelock.identity = "${ENVELOCK_IDENTITY_PATH}"' \
        > "$PHP_INI_DIR/conf.d/50-envelock-identity.ini"; \
    printf '%s\n' \
        '; Envelock image defaults: what protected code needs (docs/DOCKER.md). Override in a later ini.' \
        '; dl() and FFI can read decrypted code out of memory: a --no-ffi package (recommend turns it on)' \
        '; refuses to load while either is usable, and PHP without a php.ini leaves enable_dl On.' \
        'enable_dl = Off' \
        'ffi.enable = 0' \
        '; OPcache would keep decrypted opcodes; the loader refuses protected files under it unless' \
        '; envelock.allow_opcache=1 and the tree is blacklisted. PHP 8.5+ always loads it.' \
        'opcache.enable = 0' \
        'opcache.enable_cli = 0' \
        > "$PHP_INI_DIR/conf.d/40-envelock-defaults.ini"; \
    test "$(php -r 'echo ini_get("enable_dl") ? "on" : "off";')" = off; \
    php --ri envelock

COPY docker/envelock-entrypoint /usr/local/bin/envelock-entrypoint
RUN chmod 0755 /usr/local/bin/envelock-entrypoint
ENTRYPOINT ["envelock-entrypoint"]

# PHP-FPM (docker build --target fpm, on a php:<version>-fpm-bookworm PHP_IMAGE): the base image's own
# pool configuration (workers as www-data, listening on 9000), started through the entrypoint so the
# master finds the identity.
FROM loader AS fpm
EXPOSE 9000
CMD ["php-fpm"]

# The command-line image, the default (last) target: `docker run <image>` prints the loader's status.
FROM loader AS cli
CMD ["php", "--ri", "envelock"]
