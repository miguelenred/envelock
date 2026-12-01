#!/bin/sh
# Release build of one musl (Alpine) loader, run INSIDE an Alpine container by .github/workflows/
# release.yml (docker run on the host runner: GitHub's JavaScript actions cannot run in a musl
# container). The same recipe as the glibc loaders: OpenSSL 3.5.9 and PHP from their tarballs, every
# download checked against its SHA-256, OpenSSL linked into the module, then tests/test_native.py
# against the built loader with a throwaway identity.
#
# Environment: MINOR (8.2..8.6), PHP (the exact version), SHA (the PHP tarball's SHA-256), ARCH
# (x86_64 | aarch64), OT (OpenSSL's Configure target). Writes out/linux-$ARCH-musl/php-$MINOR-nts/.
set -eux
: "${MINOR:?}" "${PHP:?}" "${SHA:?}" "${ARCH:?}" "${OT:?}"
apk add --no-cache bash build-base autoconf pkgconf perl linux-headers openssl-dev curl xz tar file binutils \
    python3 py3-pip git
cat /proc/sys/kernel/random/uuid | tr -d - > /etc/machine-id   # a real server has an identity
work=/tmp/build
mkdir -p "$work"
(
  cd "$work"
  curl -fsSL -o openssl.tar.gz https://github.com/openssl/openssl/releases/download/openssl-3.5.9/openssl-3.5.9.tar.gz
  echo "603f5602e2eef00d77fbd429d34dcd5822bb301757a1bc9cdb24c670f1eb859a  openssl.tar.gz" | sha256sum -c -
  tar -xzf openssl.tar.gz
  cd openssl-3.5.9
  ./Configure "$OT" no-shared no-module no-engine no-autoload-config no-tests no-docs -fPIC \
    --prefix=/opt/envelock-openssl --openssldir=/etc/envelock-openssl --libdir=lib > /dev/null
  make -j4 build_libs > /dev/null
  make install_dev > /dev/null
)
(
  cd "$work"
  curl -fsSL -o php.tar.xz "https://www.php.net/distributions/php-$PHP.tar.xz"
  echo "$SHA  php.tar.xz" | sha256sum -c -
  tar -xf php.tar.xz
  cd "php-$PHP"
  ./configure --prefix=/opt/php --disable-all \
    --enable-cli --disable-cgi --enable-fpm --disable-phpdbg --enable-opcache --disable-opcache-jit \
    --enable-tokenizer --enable-ctype --enable-posix --enable-pcntl --enable-filter --with-openssl > /dev/null
  make -j4 > /dev/null
  make install > /dev/null
  /opt/php/bin/php -v
)
out="out/linux-$ARCH-musl/php-$MINOR-nts/envelock.so"
PHP=/opt/php/bin/php PHPIZE=/opt/php/bin/phpize PHP_CONFIG=/opt/php/bin/php-config \
  ENVELOCK_OPENSSL_STATIC=/opt/envelock-openssl ENVELOCK_JOBS=4 bash scripts/build-unix.sh "$out"
python3 -m venv /tmp/venv
/tmp/venv/bin/python -m pip install -q --require-hashes -r requirements.lock
mkdir -p /tmp/keys
/tmp/venv/bin/python encoder/envelock.py init-owner --no-encrypt --no-recovery --out /tmp/keys/owner.json
/tmp/venv/bin/python encoder/envelock.py init-recipient --no-encrypt --label ci-release --out /tmp/keys/recipient.json
PATH="/opt/php/bin:$PATH" PKG_CONFIG_PATH=/opt/envelock-openssl/lib/pkgconfig PKG_CONFIG="pkg-config --static" \
  LDFLAGS="-Wl,--exclude-libs,ALL" ENVELOCK_REQUIRE_NATIVE=1 ENVELOCK_TEST_EXTENSION="$PWD/$out" \
  ENVELOCK_TEST_OWNER=/tmp/keys/owner.json ENVELOCK_TEST_RECIPIENT=/tmp/keys/recipient.json \
  /tmp/venv/bin/python -m pytest -q -p no:cacheprovider tests/test_native.py
