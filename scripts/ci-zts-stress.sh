#!/bin/bash
# Thread stress of the loader in a thread-safe PHP (CI, checks.yml "zts-threads"): THREADS threads of
# one process each serve REQUESTS requests of tests/zts/app through the embed SAPI, as a bytecode
# package and as a source package, ROUNDS times. Every request must print "OK 10087"; a wrong value, a
# refusal, a fatal error or a crash fails the job (tests/zts/stress.c).
#
# Usage: scripts/ci-zts-stress.sh <php prefix built with --enable-zts --enable-embed> [threads] [requests] [rounds]
set -euo pipefail
Z=$1; THREADS=${2:-8}; REQUESTS=${3:-300}; ROUNDS=${4:-3}
REPO=$(cd "$(dirname "$0")/.." && pwd)
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
export PATH="$Z/bin:$PATH"
php -n -r 'if (!PHP_ZTS) { fwrite(STDERR, "not a thread-safe PHP\n"); exit(1); } echo "PHP ", PHP_VERSION, " ZTS\n";'

build() {   # build <name> [configure flags...]: the loader as the release builds it, without OpenSSL linked in
  local name=$1; shift
  local d="$W/build-$name"
  mkdir -p "$d"
  cp "$REPO"/extension/*.c "$REPO"/extension/*.h "$REPO"/extension/config.m4 "$d/"
  cp -R "$REPO/extension/opcache" "$REPO/extension/third_party" "$d/"
  (cd "$d" && phpize > /dev/null && ./configure --enable-envelock "$@" > configure.log 2>&1 \
     && make -j"$(nproc)" > make.log 2>&1) || { echo "build $name failed"; tail -40 "$d/configure.log" "$d/make.log"; exit 1; }
  if grep -q 'warning:' "$d/make.log"; then grep 'warning:' "$d/make.log"; echo "build $name has warnings"; exit 1; fi
  cp "$d/modules/envelock.so" "$W/$name.so"
}
build server
build emit --enable-envelock-bcemit
php -n -d extension="$W/emit.so" -r 'echo function_exists("envelock_bc_emit") ? "emitter ready\n" : "no emitter\n";'

python - "$REPO" "$W" "$Z/bin/php" <<'PY'
import importlib.util, shutil, sys, uuid
from pathlib import Path
repo, w, php = Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3]
spec = importlib.util.spec_from_file_location("envelock", repo / "encoder" / "envelock.py")
a = importlib.util.module_from_spec(spec); spec.loader.exec_module(a)
owner, rec = a.make_owner(), a.make_recipient("zts-stress")
a.secret_write(w / "identity.bin", a.identity_bundle_bytes([a.make_identity(rec, owner)]))
app, pub = repo / "tests" / "zts" / "app", [a.recipient_public(rec)]
a.pack_tree(app, w / "bc-out", pub, owner, str(uuid.uuid4()), bytecode=True,
            bytecode_loader=str(w / "emit.so"), bytecode_php=php, deploy_root=w / "bc")
shutil.copytree(w / "bc-out", w / "bc", dirs_exist_ok=True)
a.pack_tree(app, w / "src", pub, owner, str(uuid.uuid4()))
print("packed bytecode and source packages")
PY

for pkg in bc src; do
  printf 'single-threaded %s: ' "$pkg"
  php -n -d extension="$W/server.so" -d envelock.identity="$W/identity.bin" "$W/$pkg/index.php"
done
cc -O1 -g $(php-config --includes) "$REPO/tests/zts/stress.c" -L"$Z/lib" -lphp -Wl,-rpath,"$Z/lib" \
  -lpthread -o "$W/stress"
# The harness reads its settings from this php.ini (PHPRC): php_embed_init() replaces ini_entries.
printf '%s\n' "extension=$W/server.so" "envelock.identity=$W/identity.bin" "opcache.enable=0" \
  "opcache.enable_cli=0" "display_errors=1" "html_errors=0" > "$W/php.ini"
export PHPRC="$W/php.ini"
status=0
for round in $(seq 1 "$ROUNDS"); do
  for pkg in bc src; do
    printf 'round %s %s: ' "$round" "$pkg"
    if ! "$W/stress" "$W/$pkg/index.php" "$THREADS" "$REQUESTS" 2> "$W/stress.err"; then
      status=1
      head -20 "$W/stress.err"
    fi
  done
done
exit $status
