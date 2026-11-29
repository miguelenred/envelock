"""Measure the per-file cost of protected PHP versus plain PHP.

Usage: python scripts/bench.py /path/to/envelock.so [php-binary]

Generates N small PHP files (~1.9 KB), packs them for a throw-away identity, and times
including all of them inside one PHP process (OPcache off). Reports the minimum of several
runs in microseconds per file. Keys and files live in a temporary directory that is removed.

It also packs the same tree in bytecode mode (objective O1) and reports it, because the two
modes have opposite cost profiles: source mode pays compilation per request, bytecode mode pays
deserialization of a much larger payload instead. Timing them in one process, as here, is what
makes the comparison meaningful — a cold `php` process drowns both in start-up noise.

Two more measurements describe a real deployment, which the first two lines do not:
- the same tree packed with the runtime manifest, which is what `pack` does by default
  (`--enforce-manifest`): every request then also checks that each listed file is present;
- warm requests, through `php-cgi -T N` next to the given PHP (one process serving N requests,
  like a PHP-FPM worker): the first request pays the signature checks, the later ones reuse the
  worker's verification caches. Skipped when there is no php-cgi.
The peak memory (PHP's own and the process's RSS) is reported for each arm.
"""

import os
import re
import subprocess  # nosec B404 # runs the local php binary with an argument list
import sys
import tempfile
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "encoder"))
import envelock as a  # noqa: E402


# Overridable for longer, lower-noise comparisons (e.g. ENVELOCK_BENCH_WARM=60 on a busy machine).
def _setting(name: str, default: int, least: int) -> int:
    """An override, refused below the least value the measurement needs (a warm run compares at least
    two requests; no files would divide by zero)."""
    value = int(os.environ.get(name, str(default)))
    if value < least:
        raise SystemExit(f"{name} must be at least {least} (got {value})")
    return value


FILES = _setting("ENVELOCK_BENCH_FILES", 300, 1)
RUNS = _setting("ENVELOCK_BENCH_RUNS", 7, 1)
WARM = _setting("ENVELOCK_BENCH_WARM", 25, 2)
WARM_PROCESSES = _setting("ENVELOCK_BENCH_WARM_PROCESSES", 3, 1)
# One request: include every file, then report the time it took, PHP's peak memory and the
# process's peak RSS (getrusage's ru_maxrss: KiB on Linux; 0 where PHP does not report it).
SCRIPT = r"""<?php
$d = getenv('BENCH_DIR'); $t = hrtime(true);
foreach (glob($d . '/f*.php') as $f) require $f;
$e = hrtime(true) - $t; $u = function_exists('getrusage') ? getrusage() : [];
echo 'BENCH ', $e, ' ', memory_get_peak_usage(), ' ', (int)($u['ru_maxrss'] ?? 0), "\n";
"""
LINE = re.compile(r"^BENCH (\d+) (\d+) (\d+)$", re.M)


def _ini(extension, identity):
    args = ["-n", "-d", "opcache.enable=0", "-d", "opcache.enable_cli=0"]
    if extension:
        args += ["-d", f"extension={extension}", "-d", f"envelock.identity={identity}"]
    return args


def _samples(out):
    return [tuple(int(x) for x in m.groups()) for m in LINE.finditer(out)]


def run(php, extension, identity, directory, script):
    """Cold: a new php process per run; the minimum over RUNS, in us/file, and the peaks."""
    best, peak, rss = None, 0, 0
    for _ in range(RUNS):
        out = subprocess.run([php, *_ini(extension, identity), str(script)],  # nosec B603
                             capture_output=True, text=True, check=True,
                             env={**os.environ, "BENCH_DIR": str(directory)}).stdout
        (ns, mem, hwm), = _samples(out)
        best = ns if best is None else min(best, ns)
        peak, rss = max(peak, mem), max(rss, hwm)
    return best / 1000 / FILES, peak, rss


def run_warm(cgi, extension, identity, directory, script):
    """Warm: php-cgi processes serving WARM requests each (WARM_PROCESSES of them); the minimum of
    their requests 2..WARM, and the fastest first request."""
    warm, first = None, None
    for _ in range(WARM_PROCESSES):
        out = subprocess.run([cgi, "-q", "-T", str(WARM), *_ini(extension, identity), str(script)],  # nosec B603
                             capture_output=True, text=True, check=True,
                             env={**os.environ, "BENCH_DIR": str(directory)}).stdout
        samples = _samples(out)
        if len(samples) != WARM:
            raise RuntimeError(f"php-cgi answered {len(samples)} of {WARM} requests:\n{out[-2000:]}")
        w, f = min(s[0] for s in samples[1:]), samples[0][0]
        warm, first = (w, f) if warm is None else (min(warm, w), min(first, f))
    return warm / 1000 / FILES, first / 1000 / FILES


def main():
    extension = Path(sys.argv[1]).resolve()
    php = sys.argv[2] if len(sys.argv) > 2 else "php"
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        script = tmp / "bench.php"
        script.write_text(SCRIPT)
        plain = tmp / "plain"
        plain.mkdir()
        body = "".join(f"    $v[] = 'line {j} of a typical application file';\n" for j in range(40))
        for i in range(FILES):
            (plain / f"f{i:04d}.php").write_text(
                f"<?php\nfunction f{i}() {{\n    $v = [];\n{body}    return $v;\n}}\n")
        owner, recipient = a.make_owner(), a.make_recipient("bench")
        identity = tmp / "identity.bin"
        fd = os.open(identity, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(a.identity_bundle_bytes([a.make_identity(recipient, owner)]))
        public = [a.recipient_public(recipient)]
        protected = tmp / "protected"
        a.pack_tree(plain, protected, public, owner, str(uuid.uuid4()))
        manifest = tmp / "manifest"
        a.pack_tree(plain, manifest, public, owner, str(uuid.uuid4()), enforce_manifest=True)
        # Bytecode mode compiles each source at its deploy path, so the deploy root must be a
        # sibling of the sources (pack refuses a destination nested in the source tree).
        deploy = tmp / "deploy"
        bytecode = tmp / "bytecode"
        a.pack_tree(plain, bytecode, public, owner, str(uuid.uuid4()),
                    bytecode=True, bytecode_loader=str(extension), deploy_root=deploy)
        deployed = tmp / "deployed"
        deployed.mkdir()
        for item in sorted(bytecode.rglob("f*.php")):
            (deployed / item.name).write_bytes(item.read_bytes())
        version = subprocess.run([php, "-n", "-r", "echo PHP_VERSION;"], capture_output=True,  # nosec B603
                                 text=True, check=True).stdout
        arms = {"plain": (None, plain), "protected": (extension, protected),
                "manifest": (extension, manifest), "bytecode": (extension, deployed)}
        cold = {name: run(php, ext, identity, d, script) for name, (ext, d) in arms.items()}
        base, prot, code = cold["plain"][0], cold["protected"][0], cold["bytecode"][0]
        print(f"PHP {version}: plain {base:.0f} us/file, protected {prot:.0f} us/file, "
              f"overhead {prot - base:.0f} us/file ({FILES} files, min of {RUNS} runs)")
        print(f"  bytecode mode: {code:.0f} us/file "
              f"({code - prot:+.0f} us/file against source mode, {code - base:+.0f} against plain)")
        print(f"  with the runtime manifest (pack's default): {cold['manifest'][0]:.0f} us/file")
        print("  peak memory, PHP / RSS (MB): " + ", ".join(
            f"{name} {mem / 2**20:.1f} / {hwm / 1024:.1f}" for name, (_, mem, hwm) in cold.items()))
        cgi = Path(php).with_name("php-cgi")
        if not cgi.is_file():
            print("  warm requests: skipped (no php-cgi next to the php binary)")
            return
        warm = {name: run_warm(str(cgi), ext, identity, d, script) for name, (ext, d) in arms.items()}
        print(f"  warm requests (php-cgi -T {WARM}, min of requests 2..{WARM}), us/file: " + ", ".join(
            f"{name} {w:.1f}" for name, (w, _) in warm.items()))
        print("  first request in that worker, us/file: " + ", ".join(
            f"{name} {first:.0f}" for name, (_, first) in warm.items()))


if __name__ == "__main__":
    main()
