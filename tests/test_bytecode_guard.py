"""Regression tests for the bytecode-layer hardening (internal audit, Nov 2026, BC-1..BC-18).

The native tests reuse tests/test_native.py's `native` fixture and helpers: they run against the
loader under test (ENVELOCK_TEST_EXTENSION, or a POSIX build) and need the test-only bytecode entry
points (envelock_bc_emit / envelock_bc_run / envelock_bc_load_check, --enable-envelock-bcrun-unsafe).
The layer-checker tests need nothing but Python.
"""

import os
import shutil
import struct
import subprocess
import sys
import zlib
from pathlib import Path

import pytest
from test_native import (  # noqa: F401  (native is a pytest fixture)
    BYTECODE_ASSERTIONS,
    BYTECODE_SOURCE,
    _bytecode_available,
    crashed,
    describe_rc,
    native,
    php,
    php_environment,
)
from test_native import (
    ENVELOCK_BC_HEADER_SIZE as H,
)

ROOT = Path(__file__).resolve().parents[1]
CHECKER = ROOT / "scripts" / "check_bc_layers.py"
GENERATOR = ROOT / "extension" / "opcache" / "gen_persist.py"

EMIT = "$i = envelock_bc_emit($argv[1]); if ($i === false) { exit(3); } file_put_contents($argv[2], $i);"
LOAD = "var_dump(envelock_bc_load_check(file_get_contents($argv[1])));"


# ------------------------------------------------------------------------------- helpers
def _need_load_check(native):
    if _bytecode_available(native) != "yes":
        pytest.skip("no bytecode layer for this PHP version")
    if php(native, "-r", "echo function_exists('envelock_bc_load_check') ? 'y' : 'n';").stdout.strip() != "y":
        pytest.skip("loader built without the deserialize-only test entry")


def _emit(native, tmp_path, source_text, name="app", extra_ini=()):
    source = tmp_path / f"{name}.php"
    source.write_text(source_text, encoding="utf-8")
    image = tmp_path / f"{name}.bin"
    r = php(native, "-r", EMIT, str(source), str(image), extra_ini=extra_ini)
    assert r.returncode == 0, describe_rc(r.returncode) + r.stderr[-2000:]
    return source, image


def _rechecksum(blob):
    mem_size = int.from_bytes(blob[48:56], "big")
    blob[76:80] = zlib.adler32(bytes(blob[H:H + mem_size]), 1).to_bytes(4, "big")
    return blob


def _string_offset(blob, text):
    """Offset (from the program start) of the zend_string holding `text` (64-bit layout)."""
    needle = text.encode() + b"\x00"
    found = []
    start = H
    while True:
        v = blob.find(needle, start)
        if v < 0:
            break
        if int.from_bytes(blob[v - 8:v], sys.byteorder) == len(text):
            found.append(v - 24 - H)
        start = v + 1
    return found


# ------------------------------------------------------------------- BC-11: layer checker
def test_layer_checker_passes_on_the_shipped_layers():
    r = subprocess.run([sys.executable, str(CHECKER)], capture_output=True, text=True, check=False)
    assert r.returncode == 0, r.stdout + r.stderr


def test_layer_checker_flags_a_layer_that_lost_its_bounds(tmp_path):
    """A layer regenerated (or edited) without the hardening must fail the gate, naming what is gone."""
    copy = tmp_path / "opcache"
    shutil.copytree(ROOT / "extension" / "opcache", copy)
    target = copy / "php83" / "envelock_file_cache.c"
    text = target.read_text(encoding="utf-8")
    needle = "ENVELOCK_FC_CLAIM_ARRAY(p, op_array->last_literal, ENVELOCK_FC_K_ZVALS);"
    assert needle in text
    text = text.replace(needle, "")
    assert needle not in text
    text = text.replace("envelock_fc_set_handlers(op_array);", "zend_deserialize_opcode_handler(opline);")
    target.write_text(text, encoding="utf-8")
    r = subprocess.run([sys.executable, str(CHECKER), "--root", str(copy)],
                       capture_output=True, text=True, check=False)
    assert r.returncode == 1, r.stdout
    assert f"php83/envelock_file_cache.c: missing '{needle}'" in r.stdout
    assert "zend_deserialize_opcode_handler(" in r.stdout


def test_layer_checker_flags_drift_between_version_copies(tmp_path):
    copy = tmp_path / "opcache"
    shutil.copytree(ROOT / "extension" / "opcache", copy)
    bc = copy / "php85" / "envelock_bc.c"
    bc.write_text(bc.read_text(encoding="utf-8") + "\n/* drift */\n", encoding="utf-8")
    r = subprocess.run([sys.executable, str(CHECKER), "--root", str(copy)],
                       capture_output=True, text=True, check=False)
    assert r.returncode == 1 and "envelock_bc.c differs between layers" in r.stdout, r.stdout


@pytest.mark.parametrize("target, cut, reported", [
    # the loader no longer makes calls generic before choosing their handler
    ("envelock_bc_harden.h", "\t\tenvelock_fc_generic_call(opline);\n", "envelock_fc_generic_call(opline);"),
    ("envelock_bc_harden.h", "\t\topline->opcode = ZEND_DO_FCALL;\n", "opline->opcode = ZEND_DO_FCALL;"),
    # the emitter compiles with the engine's execute_ex again (DO_UCALL back in the image)
    ("php83/envelock_bc.c", "        zend_execute_ex = envelock_bc_compile_execute_ex;\n",
     "zend_execute_ex = envelock_bc_compile_execute_ex;"),
])
def test_layer_checker_refuses_a_tree_without_the_c05_call_defence(tmp_path, target, cut, reported):
    """C-05: both halves of the call-opcode defence sit where a mechanical layer regeneration (or a
    careless edit) can drop them. The checker must refuse the tree and name what is gone."""
    copy = tmp_path / "opcache"
    shutil.copytree(ROOT / "extension" / "opcache", copy)
    path = copy / target
    text = path.read_text(encoding="utf-8")
    assert cut in text, f"{target} no longer contains {cut!r}"
    path.write_text(text.replace(cut, ""), encoding="utf-8")
    r = subprocess.run([sys.executable, str(CHECKER), "--root", str(copy)],
                       capture_output=True, text=True, check=False)
    assert r.returncode == 1, r.stdout
    assert reported in r.stdout, r.stdout


def _checker_on_copy(tmp_path, edit):
    copy = tmp_path / "opcache"
    shutil.copytree(ROOT / "extension" / "opcache", copy)
    edit(copy)
    return subprocess.run([sys.executable, str(CHECKER), "--root", str(copy)],
                          capture_output=True, text=True, check=False)


def _replace(path, old, new):
    text = path.read_text(encoding="utf-8")
    assert old in text, f"{path.name} no longer contains {old!r}"
    path.write_text(text.replace(old, new), encoding="utf-8")


@pytest.mark.parametrize("target, old, new, reported", [
    # host constants folded into the image again
    ("php84/envelock_bc.c", "    CG(compiler_options) |= ZEND_COMPILE_NO_PERSISTENT_CONSTANT_SUBSTITUTION;\n", "",
     "ZEND_COMPILE_NO_PERSISTENT_CONSTANT_SUBSTITUTION"),
    # the emitter compiles through the hook chain (OPcache's SHM op_arrays) again
    ("php84/envelock_bc.c", "op_array = compile_file(file_handle, ZEND_INCLUDE);",
     "op_array = zend_compile_file(file_handle, ZEND_INCLUDE);", "zend_compile_file(file_handle"),
    # stale bytes of the previous file in the next image again
    ("php82/envelock_arena.c", "        memset(arena_base, 0, used < arena_capacity ? used : arena_capacity);\n", "",
     "memset(arena_base, 0,"),
    # PHP 8.5: the shared closure default serialized twice again
    ("php85/envelock_file_cache.c", "if (!IS_SERIALIZED(zend_ast_get_op_array(ast)->op_array)) {",
     "if (1) {", "IS_SERIALIZED(zend_ast_get_op_array(ast)->op_array)"),
])
def test_layer_checker_refuses_the_2026_11_17_bytecode_fixes_undone(tmp_path, target, old, new, reported):
    """Audit 2026-11-17: each bytecode fix is required by the checker, so a regenerated layer or a
    careless edit that drops it fails the gate, naming what is gone."""
    r = _checker_on_copy(tmp_path, lambda copy: _replace(copy / target, old, new))
    assert r.returncode == 1 and reported in r.stdout, r.stdout


def test_layer_checker_sees_every_layer_macros_and_emptied_bodies(tmp_path):
    """Audit 2026-11-17: the checker globbed php8* (an unhardened php90/ layer, which config.m4 would
    build, passed), searched for forbidden reads only below unserialize_hash (the UNSERIALIZE_STR
    macro above it reading script->corrupted passed), and matched only the SIGNATURES of the header's
    helpers (an emptied envelock_fc_finish passed)."""
    def new_layer(copy):
        shutil.copytree(copy / "php85", copy / "php90")
        _replace(copy / "php90" / "envelock_file_cache.c", "envelock_fc_finish(script);", "/* gone */")
    r = _checker_on_copy(tmp_path / "a", new_layer)
    assert r.returncode == 1 and "php90/envelock_file_cache.c: missing 'envelock_fc_finish(script);'" in r.stdout, r.stdout

    def macro(copy):
        _replace(copy / "php84" / "envelock_file_cache.c", "if (EXPECTED(!envelock_fc_corrupted)) { \\",
                 "if (EXPECTED(!script->corrupted)) { \\")
    r = _checker_on_copy(tmp_path / "b", macro)
    assert r.returncode == 1 and "php84/envelock_file_cache.c: forbidden on the unserialize side 'script->corrupted'" in r.stdout, r.stdout

    def empty_finish(copy):
        header = copy / "envelock_bc_harden.h"
        text = header.read_text(encoding="utf-8")
        signature = "static void envelock_fc_finish(envelock_persistent_script *script)"
        start = text.index(signature)
        open_at = text.index("{", start)
        depth, end = 0, open_at
        for i in range(open_at, len(text)):
            depth += {"{": 1, "}": -1}.get(text[i], 0)
            if depth == 0:
                end = i
                break
        header.write_text(text[:open_at] + "{\n\t(void) script;\n}" + text[end + 1:], encoding="utf-8")
    r = _checker_on_copy(tmp_path / "c", empty_finish)
    assert r.returncode == 1 and "envelock_fc_finish" in r.stdout and "empty body" in r.stdout, r.stdout
    assert _checker_on_copy(tmp_path / "d", lambda copy: None).returncode == 0


def test_generator_refuses_to_overwrite_a_hardened_layer(tmp_path):
    """gen_persist.py emits the upstream (unhardened) traversal: it must not silently replace a
    shipped layer."""
    before = (ROOT / "extension" / "opcache" / "php84" / "envelock_file_cache.c").read_bytes()
    r = subprocess.run([sys.executable, str(GENERATOR), str(tmp_path / "no-php-src"), "8.4"],
                       capture_output=True, text=True, check=False)
    assert r.returncode == 3, r.stdout + r.stderr
    assert "REFUSED" in r.stderr and "check_bc_layers.py" in r.stderr
    assert (ROOT / "extension" / "opcache" / "php84" / "envelock_file_cache.c").read_bytes() == before


# --------------------------------------------------------- BC-1: a fatal after a rejection
def test_fatal_error_after_a_rejected_image_does_not_crash(native, tmp_path):
    """A rejected load must leave the engine as it found it. A fault caught by the guard used to leave
    EG(bailout) pointing into a dead frame, so the NEXT fatal error longjmp'ed into it (0xC0000409 on
    Windows); in production a rejection is always followed by a fatal. Each corrupted image is loaded
    and then a fatal is raised: the process must end with that fatal, not a crash."""
    _need_load_check(native)
    _, image = _emit(native, tmp_path, BYTECODE_SOURCE)
    base = image.read_bytes()
    mem_size = int.from_bytes(base[48:56], "big")
    script_offset = int.from_bytes(base[64:72], "big")
    tampered = tmp_path / "t.bin"
    probe = LOAD + " trigger_error('probe', E_USER_ERROR);"
    cases = list(range(H + script_offset, min(H + mem_size - 4, H + script_offset + 520), 8))
    cases.append(76)                                       # a header-level rejection (bad checksum)
    for off in cases:
        blob = bytearray(base)
        blob[off:off + 4] = (0x7FFFFFFF).to_bytes(4, sys.byteorder)
        if off != 76:
            _rechecksum(blob)
        tampered.write_bytes(bytes(blob))
        r = php(native, "-r", probe, str(tampered))
        assert not crashed(r.returncode), f"offset {off - H}: {describe_rc(r.returncode)} {r.stderr[-300:]}"
        assert "probe" in r.stderr, f"offset {off - H}: the fatal after the load never ran: {r.stderr[-300:]}"


# ------------------------------------------------- BC-3/4/9/12/15: corrupted counts and fields
def test_corrupted_counts_and_fields_are_rejected_without_a_crash(native, tmp_path):
    """Every word of the script record, then a stride across the whole program, forced to a hostile
    count (0x7fffffff / 0xffffffff), re-checksummed: each load must be a clean accept or a clean
    rejection. At least some must be caught by the validation itself (not merely survive)."""
    _need_load_check(native)
    _, image = _emit(native, tmp_path, BYTECODE_SOURCE)
    base = image.read_bytes()
    mem_size = int.from_bytes(base[48:56], "big")
    script_offset = int.from_bytes(base[64:72], "big")
    tampered = tmp_path / "t.bin"
    record = range(H + script_offset, min(H + mem_size - 4, H + script_offset + 400), 4)
    spread = range(H, H + mem_size - 4, 96)
    validated = 0
    for index, off in enumerate(sorted(set(record) | set(spread))):
        value = 0x7FFFFFFF if index % 2 == 0 else 0xFFFFFFFF
        blob = bytearray(base)
        blob[off:off + 4] = value.to_bytes(4, sys.byteorder)
        tampered.write_bytes(bytes(_rechecksum(blob)))
        r = php(native, "-r", LOAD, str(tampered))
        assert not crashed(r.returncode), f"offset {off - H}: {describe_rc(r.returncode)} {r.stderr[-300:]}"
        clean_fatal = r.returncode == 255 and "Fatal error" in r.stderr   # e.g. a forged redeclaration
        assert r.stdout.strip() in ("bool(true)", "bool(false)") or clean_fatal, (
            f"offset {off - H}: {r.stdout!r} {r.stderr[-300:]}")
        if "corrupt bytecode image" in r.stderr:
            validated += 1
    assert validated > 0, "no corruption was caught by the deserializer's own checks"


def test_a_deeply_nested_constant_still_loads(native, tmp_path):
    """The recursion budget (BC-13) must not refuse a legitimately nested literal."""
    _need_load_check(native)
    depth = 300
    source_text = "<?php const DEEP = " + "[" * depth + "1" + "]" * depth + ";\n" \
                  "$d = DEEP; $n = 0; while (is_array($d)) { $d = $d[0]; $n++; } echo $n, \"\\n\";\n"
    _, image = _emit(native, tmp_path, source_text)
    r = php(native, "-r", "var_dump(envelock_bc_run(file_get_contents($argv[1])));", str(image))
    assert r.returncode == 0, describe_rc(r.returncode) + r.stderr[-1000:]
    assert r.stdout.strip().splitlines() == [str(depth), "bool(true)"]


# ----------------------------------------------------------------- BC-6: early-binding slot
EARLY_BINDING_SOURCE = """<?php
class EnvChildX extends EnvBaseX {}
echo "ok\\n";
"""


@pytest.mark.parametrize("slot", [0x7FFFFFF8, 0x00000003])
def test_early_binding_cache_slot_out_of_range_is_rejected(native, tmp_path, slot):
    """The install step stores the bound class at run_time_cache + cache_slot, a value read from the
    image: a slot outside the cache (or misaligned) must be refused, never written."""
    _need_load_check(native)
    _, image = _emit(native, tmp_path, EARLY_BINDING_SOURCE)
    blob = bytearray(image.read_bytes())
    child = _string_offset(blob, "envchildx")
    parent = _string_offset(blob, "envbasex")
    if not child or not parent:
        pytest.skip("could not locate the early-binding names in this build's image")
    records = []
    for c in child:
        for p in parent:
            pattern_c, pattern_p = struct.pack("<Q", c), struct.pack("<Q", p)
            pos = H
            while True:
                pos = blob.find(pattern_c, pos)
                if pos < 0:
                    break
                if (pos - H) % 8 == 0 and blob[pos + 16:pos + 24] == pattern_p:
                    records.append(pos)
                pos += 1
    if len(records) != 1:
        pytest.skip(f"expected one early-binding record, found {len(records)}")
    untouched = php(native, "-r", LOAD, str(image))
    assert untouched.stdout.strip() == "bool(true)", untouched.stderr[-1000:]
    slot_at = records[0] + 24
    blob[slot_at:slot_at + 4] = struct.pack("<I", slot)
    tampered = tmp_path / "slot.bin"
    tampered.write_bytes(bytes(_rechecksum(blob)))
    r = php(native, "-r", LOAD, str(tampered))
    assert not crashed(r.returncode), describe_rc(r.returncode)
    assert r.stdout.strip() == "bool(false)", r.stdout + r.stderr[-1000:]
    assert "early binding cache slot out of range" in r.stderr


# ------------------------------------------------------- BC-10: extension missing at run time
def _ext_dir_ini():
    php_bin = shutil.which("php")
    if not php_bin:
        return ()
    ext = Path(php_bin).resolve().parent / "ext"
    return ("-d", f"extension_dir={ext}") if ext.is_dir() else ()


def test_an_image_calling_a_missing_extension_does_not_crash(native, tmp_path):
    """Packed where mbstring was loaded, run where it is not: the call must fail as PHP does
    ('Call to undefined function'), not crash the worker. Before the fix the emitter compiled the call
    to INIT_FCALL, which assumes the function exists, and the run segfaulted."""
    _need_load_check(native)
    probe = subprocess.run(["php", "-n", *_ext_dir_ini(), "-d", "extension=mbstring", "-r",
                            "echo extension_loaded('mbstring') ? 1 : 0;"],
                           capture_output=True, text=True, check=False, env=php_environment())
    bare = subprocess.run(["php", "-n", "-r", "echo extension_loaded('mbstring') ? 1 : 0;"],
                          capture_output=True, text=True, check=False, env=php_environment())
    if probe.stdout.strip() != "1" or bare.stdout.strip() != "0":
        pytest.skip("mbstring is not available as a loadable shared extension here")
    source_text = "<?php\necho \"start\\n\";\necho mb_strlen(\"abc\"), \"\\n\";\n"
    _, image = _emit(native, tmp_path, source_text, extra_ini=(*_ext_dir_ini(), "-d", "extension=mbstring"))
    r = php(native, "-r", "envelock_bc_run(file_get_contents($argv[1]));", str(image))
    assert not crashed(r.returncode), describe_rc(r.returncode)
    assert "start" in r.stdout
    assert "Call to undefined function mb_strlen()" in (r.stdout + r.stderr)
    ok = php(native, "-r", "envelock_bc_run(file_get_contents($argv[1]));", str(image),
             extra_ini=(*_ext_dir_ini(), "-d", "extension=mbstring"))
    assert ok.returncode == 0 and ok.stdout.splitlines() == ["start", "3"], ok.stderr[-1000:]


def test_namespaced_calls_to_internal_functions_roundtrip(native, tmp_path):
    """Unqualified calls in a namespace used to compile to frameless calls even with internal
    functions ignored; the image must not carry them (the loader refuses them) and must still behave
    like its source."""
    _need_load_check(native)
    source_text = """<?php
namespace App\\Util;
function check(array $a, string $s): string {
    return (in_array(3, $a) ? "yes" : "no") . ":" . strlen($s) . ":" . substr($s, 1, 2) . ":"
        . (str_contains($s, "b") ? "b" : "-") . ":" . implode(",", $a) . ":" . max(1, 7) . ":" . \\strlen("xyz");
}
echo check([1, 2, 3], "abcd"), "\\n";
"""
    source, image = _emit(native, tmp_path, source_text)
    plain = subprocess.run(["php", "-n", str(source)], capture_output=True, text=True, check=False,
                           env=php_environment())
    r = php(native, "-r", "envelock_bc_run(file_get_contents($argv[1]));", str(image))
    assert r.returncode == 0, describe_rc(r.returncode) + r.stderr[-1000:]
    assert r.stdout == plain.stdout


# ------------------------------------------------------ BC-16: SAPI-independent image identity
def _php_cgi():
    php_bin = shutil.which("php")
    candidates = [shutil.which("php-cgi")]
    if php_bin:
        candidates.append(str(Path(php_bin).resolve().parent / ("php-cgi.exe" if os.name == "nt" else "php-cgi")))
    for c in candidates:
        if c and Path(c).exists():
            return c
    return None


def test_a_cli_packed_image_loads_under_php_cgi(native, tmp_path):
    """The image used to carry zend_system_id, which also hashes the SAPI's engine hooks (the Windows
    CLI's Ctrl+C interrupt handler, pcntl on Linux), so a CLI-packed image was refused by php-cgi/FPM of
    the same build. It must load there, and PHP_SAPI/PHP_BINARY must be the RUNNING process', not the
    packer's (they used to be folded into the image at pack time)."""
    _need_load_check(native)
    cgi = _php_cgi()
    if cgi is None:
        pytest.skip("no php-cgi next to the php under test")
    _, image = _emit(native, tmp_path, "<?php echo PHP_SAPI, '|', php_sapi_name(), '|', basename(PHP_BINARY), \"\\n\";\n",
                     name="sapi")
    runner = tmp_path / "run.php"
    runner.write_text("<?php var_dump(envelock_bc_run(file_get_contents($argv[1] ?? getenv('ENVELOCK_IMAGE'))));\n",
                      encoding="utf-8")
    env = php_environment()
    env["ENVELOCK_IMAGE"] = str(image)
    r = subprocess.run([cgi, "-n", "-q", "-d", f"extension={native[1]}", "-d", "display_errors=1",
                        "-d", "opcache.enable=0", str(runner)],
                       capture_output=True, text=True, check=False, env=env, timeout=120)
    assert not crashed(r.returncode), describe_rc(r.returncode)
    out = r.stdout.replace("\r", "")
    assert "bool(true)" in out, out + r.stderr
    assert out.splitlines()[0].startswith("cgi-fcgi|cgi-fcgi|php-cgi"), out


# ------------------------------------------- BC-14: PHP 8.5 constant-expression closures, attributes
PHP85_SOURCE = """<?php
#[Attribute(Attribute::TARGET_ALL)]
final class EnvAttr { public function __construct(public string $v) {} }
#[EnvAttr("on-a-constant")]
const ENV_ATTRIBUTED = 5;
final class EnvK {
    public const F = static function (int $x): int { return $x * 7; };
    public const G = strlen(...);
}
$attrs = (new ReflectionConstant('ENV_ATTRIBUTED'))->getAttributes();
echo ENV_ATTRIBUTED, "|", (EnvK::F)(3), "|", (EnvK::G)("abcd"), "|", $attrs[0]->newInstance()->v, "\\n";
"""


def test_php85_constant_expression_closures_and_attributed_constants_roundtrip(native, tmp_path):
    """The 8.5-only paths of the deserializer (ZEND_AST_OP_ARRAY, ZEND_AST_CALLABLE_CONVERT whose cached
    function pointer is now always reset, ZEND_DECLARE_ATTRIBUTED_CONST whose OP_DATA literal is now
    checked) must still reproduce the program exactly."""
    _need_load_check(native)
    version = php(native, "-r", "echo PHP_VERSION_ID;").stdout.strip()
    if not version.isdigit() or int(version) < 80500:
        pytest.skip("PHP 8.5 feature")
    source, image = _emit(native, tmp_path, PHP85_SOURCE)
    plain = subprocess.run(["php", "-n", str(source)], capture_output=True, text=True, check=False,
                           env=php_environment())
    assert plain.returncode == 0, plain.stderr[-1000:]
    r = php(native, "-r", "envelock_bc_run(file_get_contents($argv[1]));", str(image))
    assert r.returncode == 0, describe_rc(r.returncode) + r.stderr[-1000:]
    assert r.stdout == plain.stdout == "5|21|4|on-a-constant\n"


# ------------------------------------------------------ PHP 8.6: partial function application
PHP86_SOURCE = """<?php
function env_add3(int $a, int $b, int $c): int { return $a + 10 * $b + 100 * $c; }
final class EnvPfa {
    public const P = env_add3(1, ?, 3);
    public const F = strlen(...);
}
$f = env_add3(?, 2, ?);
$g = env_add3(4, ...);
echo $f(1, 3), "|", (EnvPfa::P)(2), "|", $g(5, 6), "|", (EnvPfa::F)("abc"), "\\n";
"""


def test_php86_partial_function_application_roundtrip(native, tmp_path):
    """PHP 8.6 partial function application: the callable node's new fields (file, name, argument list)
    and ZEND_CALLABLE_CONVERT_PARTIAL must reproduce the program. The image lives in request memory, so
    the loader clears their "cacheable in shared memory" flag: the same image run again and again in
    one worker (php-cgi -T) must keep giving the same answer, with no entry outliving its request."""
    _need_load_check(native)
    version = php(native, "-r", "echo PHP_VERSION_ID;").stdout.strip()
    if not version.isdigit() or int(version) < 80600:
        pytest.skip("PHP 8.6 feature")
    source, image = _emit(native, tmp_path, PHP86_SOURCE)
    plain = subprocess.run(["php", "-n", str(source)], capture_output=True, text=True, check=False,
                           env=php_environment())
    assert plain.returncode == 0, plain.stderr[-1000:]
    r = php(native, "-r", "envelock_bc_run(file_get_contents($argv[1]));", str(image))
    assert r.returncode == 0, describe_rc(r.returncode) + r.stderr[-1000:]
    assert r.stdout == plain.stdout == "321|321|654|3\n"
    cgi = _php_cgi()
    if cgi is None:
        return
    runner = tmp_path / "run.php"
    runner.write_text("<?php envelock_bc_run(file_get_contents(getenv('ENVELOCK_IMAGE')));\n", encoding="utf-8")
    env = php_environment()
    env["ENVELOCK_IMAGE"] = str(image)
    r = subprocess.run([cgi, "-n", "-q", "-T", "5", "-d", f"extension={native[1]}", "-d", "display_errors=1",
                        "-d", "opcache.enable=0", str(runner)],
                       capture_output=True, text=True, check=False, env=env, timeout=120)
    assert not crashed(r.returncode), describe_rc(r.returncode)
    assert r.stdout.replace("\r", "") == "321|321|654|3\n" * 5, r.stdout + r.stderr


# -------------------------------------------- audit 2026-11-29: forged operands and nodes refused
ZEND_OP_SIZE = 32            # handler 8, op1/op2/result/extended_value/lineno 4 each, 4 type bytes
IS_CONST_TYPE, IS_UNUSED_TYPE = 1, 0           # Zend: IS_UNUSED 0, CONST 1, TMP 2, VAR 4, CV 8


def _version_id(native):
    version = php(native, "-r", "echo PHP_VERSION_ID;").stdout.strip()
    return int(version) if version.isdigit() else 0


def _oplines(blob, mem_size, opcode):
    """Offsets of the (64-bit) zend_op records with this opcode and plausible operand types."""
    found = []
    types = {0, 1, 2, 4, 8}           # UNUSED, CONST, TMP_VAR, VAR, CV
    for off in range(H, H + mem_size - ZEND_OP_SIZE + 1, 8):
        rec = blob[off:off + ZEND_OP_SIZE]
        if rec[28] == opcode and rec[29] in types and rec[30] in types and rec[31] in types:
            found.append(off)
    return found


def _load_tampered(native, tmp_path, blob, name="t.bin"):
    tampered = tmp_path / name
    tampered.write_bytes(bytes(_rechecksum(blob)))
    r = php(native, "-r", LOAD, str(tampered))
    assert not crashed(r.returncode), describe_rc(r.returncode) + r.stderr[-500:]
    return r


def _forge_and_expect(native, tmp_path, base, offsets, mutate, reason):
    """Each candidate record mutated in turn: at least one must be refused for `reason`, and none may
    crash (a candidate that was not really an opline may load or be refused otherwise)."""
    refused = 0
    for off in offsets:
        blob = bytearray(base)
        mutate(blob, off)
        r = _load_tampered(native, tmp_path, blob)
        if reason in r.stderr:
            refused += 1
    assert refused, f"no forged record was refused for {reason!r}"


CLOSURE_SOURCE = """<?php
$f = function (int $x): int { return $x * 3; };
echo $f(14), "\\n";
"""


def test_a_forged_closure_index_is_refused(native, tmp_path):
    """DECLARE_LAMBDA_FUNCTION takes its closure from dynamic_func_defs[op2.num], unchecked by the
    VM: an index past the op_array's own nested functions must be refused, never read."""
    _need_load_check(native)
    _, image = _emit(native, tmp_path, CLOSURE_SOURCE)
    base = image.read_bytes()
    mem_size = int.from_bytes(base[48:56], "big")
    assert php(native, "-r", LOAD, str(image)).stdout.strip() == "bool(true)"
    offsets = _oplines(base, mem_size, 142)            # ZEND_DECLARE_LAMBDA_FUNCTION
    if not offsets:
        pytest.skip("no DECLARE_LAMBDA_FUNCTION record found in this build's image")

    def mutate(blob, off):
        blob[off + 12:off + 16] = struct.pack("<I", 99)     # op2.num
    _forge_and_expect(native, tmp_path, base, offsets, mutate, "closure index out of range")


def test_php86_type_assert_opcode_is_refused(native, tmp_path):
    """TYPE_ASSERT (8.6) indexes this process' function table with a value from the image: an image
    holding one is refused, like the frameless calls."""
    _need_load_check(native)
    if _version_id(native) < 80600:
        pytest.skip("PHP 8.6 opcode")
    _, image = _emit(native, tmp_path, "<?php echo strlen('abc'), \"\\n\";\n")
    base = image.read_bytes()
    mem_size = int.from_bytes(base[48:56], "big")
    offsets = _oplines(base, mem_size, 136)            # ZEND_ECHO
    if not offsets:
        pytest.skip("no ECHO record found in this build's image")

    def mutate(blob, off):
        blob[off + 28] = 211                            # ZEND_TYPE_ASSERT
    _forge_and_expect(native, tmp_path, base, offsets, mutate, "invalid opcode")


@pytest.mark.parametrize("field,reason", [
    ("slot", "cache slot out of range"),
    ("misaligned", "cache slot out of range"),       # a bit past the two flags lands in the slot
    ("const_args", "partial application constant arguments"),
    ("name", "partial application without a name"),
])
def test_php86_forged_partial_application_operands_are_refused(native, tmp_path, field, reason):
    """ZEND_CALLABLE_CONVERT_PARTIAL's operands (the closure's name, the named positions or the
    constant-argument bitset, the cache slot and its flags) are used unchecked by the VM."""
    _need_load_check(native)
    if _version_id(native) < 80600:
        pytest.skip("PHP 8.6 feature")
    _, image = _emit(native, tmp_path, PHP86_SOURCE)
    base = image.read_bytes()
    mem_size = int.from_bytes(base[48:56], "big")
    offsets = _oplines(base, mem_size, 212)            # ZEND_CALLABLE_CONVERT_PARTIAL
    if field == "const_args":
        offsets = [o for o in offsets if base[o + 30] == IS_UNUSED_TYPE]
    if not offsets:
        pytest.skip("no CALLABLE_CONVERT_PARTIAL record of that shape in this build's image")

    def mutate(blob, off):
        if field == "slot":
            blob[off + 20:off + 24] = struct.pack("<I", 0x7FFFFFF0)
        elif field == "misaligned":
            value = struct.unpack("<I", bytes(blob[off + 20:off + 24]))[0]
            blob[off + 20:off + 24] = struct.pack("<I", value | 4)
        elif field == "const_args":
            blob[off + 12:off + 16] = struct.pack("<I", 0xFFFFFFFF)
        else:
            blob[off + 29] = IS_UNUSED_TYPE
    _forge_and_expect(native, tmp_path, base, offsets, mutate, reason)


ENUM_SOURCE = """<?php
interface EnvHasLabel { const PREFIX = "x-"; public function label(): string; }
enum EnvSuit: string implements EnvHasLabel {
    const FIRST = self::Hearts;
    case Hearts = 'H';
    const WILD = 'w';
    case Spades = 'S';
    case Clubs = 'C';
    public function label(): string { return self::PREFIX . $this->name; }
}
enum EnvPure { case One; case Two; case Three; }
enum EnvNum: int { case Low = 1; case High = 10 * 2; }
echo EnvSuit::FIRST->label(), "|", EnvSuit::from('S')->name, "|", count(EnvSuit::cases()), "|",
     EnvPure::Three->name, "|", EnvPure::cases()[1]->name, "|", EnvNum::High->value, "|",
     EnvNum::tryFrom(1)?->name, "|", EnvSuit::WILD, "\\n";
"""


def test_enums_roundtrip(native, tmp_path):
    """Pure and backed enums, constants between the cases, an interface constant, a computed backing
    value: the enum case checks (8.6) must accept every case the compiler writes."""
    _need_load_check(native)
    source, image = _emit(native, tmp_path, ENUM_SOURCE)
    plain = subprocess.run(["php", "-n", str(source)], capture_output=True, text=True, check=False,
                           env=php_environment())
    assert plain.returncode == 0, plain.stderr[-1000:]
    r = php(native, "-r", "envelock_bc_run(file_get_contents($argv[1]));", str(image))
    assert r.returncode == 0, describe_rc(r.returncode) + r.stderr[-1000:]
    assert r.stdout == plain.stdout == "x-Hearts|Spades|3|Three|Two|20|Low|w\n"


def test_php86_a_forged_enum_case_number_is_refused(native, tmp_path):
    """8.6 trusts the case number of an enum case node: it must be the case's own ordinal."""
    _need_load_check(native)
    if _version_id(native) < 80600:
        pytest.skip("PHP 8.6 feature")
    _, image = _emit(native, tmp_path, "<?php enum EnvTwo { case A; case B; }\necho EnvTwo::B->name, \"\\n\";\n")
    base = image.read_bytes()
    mem_size = int.from_bytes(base[48:56], "big")
    zend_ast_zval = 64                                  # ZEND_AST_ZVAL (1 << ZEND_AST_SPECIAL_SHIFT)
    candidates = []
    needle = struct.pack("<qI", 2, 4)                   # zval: lval 2, type IS_LONG
    pos = H
    while True:
        pos = base.find(needle, pos)
        if pos < 0 or pos >= H + mem_size:
            break
        if pos - 8 >= H and struct.unpack("<H", base[pos - 8:pos - 6])[0] == zend_ast_zval:
            candidates.append(pos)
        pos += 1
    if not candidates:
        pytest.skip("no enum case number found in this build's image")
    refused = 0
    for at in candidates:
        blob = bytearray(base)
        blob[at:at + 8] = struct.pack("<q", 7)
        r = _load_tampered(native, tmp_path, blob)
        if "enum case" in r.stderr:
            refused += 1
    assert refused, "the forged case number was not refused"


STATIC_FCC_SOURCE = """<?php
final class EnvTwice {
    public static function twice(int $x): int { return 2 * $x; }
    public const T = EnvTwice::twice(...);
    public const U = self::twice(...);
}
echo (EnvTwice::T)(21), "|", (EnvTwice::U)(4), "\\n";
"""


def test_php85_static_method_callables_in_constants_roundtrip(native, tmp_path):
    """The constant-expression call checks (8.5+) accept a static method's callable."""
    _need_load_check(native)
    if _version_id(native) < 80500:
        pytest.skip("PHP 8.5 feature")
    source, image = _emit(native, tmp_path, STATIC_FCC_SOURCE)
    plain = subprocess.run(["php", "-n", str(source)], capture_output=True, text=True, check=False,
                           env=php_environment())
    assert plain.returncode == 0, plain.stderr[-1000:]
    r = php(native, "-r", "envelock_bc_run(file_get_contents($argv[1]));", str(image))
    assert r.returncode == 0, describe_rc(r.returncode) + r.stderr[-1000:]
    assert r.stdout == plain.stdout == "42|8\n"


def test_a_string_value_without_a_string_is_refused(native, tmp_path):
    """A string zval whose pointer is NULL passed the walk (NULL looked like offset 0 and relocation
    leaves NULL alone) and was dereferenced later, by the enum case check on 8.6 or by whatever read
    the value (bytecode deserializer fuzzing, audit 2026-11-29). Every layer refuses it now."""
    _need_load_check(native)
    _, image = _emit(native, tmp_path, "<?php enum EnvNullName { case A; case B; }\necho EnvNullName::B->name, \"\n\";\n")
    base = image.read_bytes()
    mem_size = int.from_bytes(base[48:56], "big")
    targets = _string_offset(base, "EnvNullName")
    candidates = []
    for target in targets:
        needle = struct.pack("<Q", target)
        pos = H
        while True:
            pos = base.find(needle, pos)
            if pos < 0 or pos >= H + mem_size:
                break
            if (pos - H) % 8 == 0 and base[pos + 8] == 6:          # zval: value, then type IS_STRING
                candidates.append(pos)
            pos += 1
    if not candidates:
        pytest.skip("no string zval of the class name found in this build's image")
    refused = 0
    for at in candidates:
        blob = bytearray(base)
        blob[at:at + 8] = bytes(8)
        r = _load_tampered(native, tmp_path, blob)
        if "string value without a string" in r.stderr:
            refused += 1
    assert refused, "a NULL string zval was not refused"
