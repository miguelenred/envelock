/*
  +----------------------------------------------------------------------+
  | Envelock — bytecode layer (objective O1): public surface             |
  +----------------------------------------------------------------------+
  | Apache License 2.0 (see LICENSE).                                      |
  +----------------------------------------------------------------------+

  Everything the rest of Envelock needs from the persistence layer, in one place:

    envelock_bc_startup/shutdown   module lifetime
    envelock_bc_emit_file          compile a real PHP file and return its image (pack side)
    envelock_bc_load_image[_ex]    turn an image back into a runnable op_array (server side)

  The image is a flat, self-contained buffer: a metainfo record followed by the serialized
  program, where every internal pointer has been rewritten as an offset from the start of the
  buffer. That property is what makes it shippable — no pointers, no shared memory, no file.

  Fail-closed rules, all enforced here:
    * the image carries the Envelock bytecode identity of the build that produced it (PHP version,
      Zend extension build id, data layout, VM kind, op_array extension slots); a mismatch is
      refused before any pointer is rewritten;
    * the image carries an adler32 over its own bytes, checked before deserialization;
    * the deserialized program is marked process-local (script->corrupted = 1), so nothing about
      it ever pretends to live in shared memory;
    * the image carries no JIT state, so the resulting op_array runs on the VM executor.
*/

#ifdef HAVE_CONFIG_H
# include "config.h"
#endif
#ifndef PHP_WIN32
#include "php_config.h"
#endif
#include <stdlib.h>
#include <stdint.h>

#include "envelock_accel_shim.h"
#include "../../envelock_bc.h"           /* ENVELOCK_BC_SLACK and the public prototypes */

/* Crash-safety guard (internal audit, Nov 2026). The deserializer below validates the image (bounds,
 * counts, tables, opcodes: see ../envelock_bc_harden.h), but it is Zend-internal code and so is the
 * install step that follows. As hard defence in depth the whole load runs under a guard that turns a
 * wild read/write (SIGSEGV/SIGBUS/SIGFPE/SIGILL on POSIX, the matching structured exceptions on
 * Windows) into a clean rejection (return NULL), which the loader reports as "the image does not match
 * this PHP build". The bytecode layer is NTS-only (ENV-2026-03), so a process-global signal handler
 * here is safe: no other thread shares it. Under ZTS the guard is per thread (below). */
#ifdef PHP_WIN32
# include <malloc.h>                     /* _resetstkoflw */
#else
# include <signal.h>
# include <setjmp.h>
# define ENVELOCK_BC_ALTSTACK_SIZE (64 * 1024)
# ifndef ZTS
static sigjmp_buf envelock_bc_fault_jmp;
static volatile sig_atomic_t envelock_bc_fault_armed;
/* An alternate signal stack, so the handler still runs when the fault IS a main-stack overflow
 * (a corrupted pointer cycle recursing without bound), which is otherwise unrecoverable. */
static char envelock_bc_altstack[ENVELOCK_BC_ALTSTACK_SIZE];
static void envelock_bc_fault_handler(int sig)
{
    if (envelock_bc_fault_armed) {
        envelock_bc_fault_armed = 0;
        siglongjmp(envelock_bc_fault_jmp, 1);
    }
    /* Not from our deserialize window: restore the default disposition and re-raise so the normal
     * crash path runs instead of looping in this handler. */
    signal(sig, SIG_DFL);
    raise(sig);
}
# else
/* ZTS (ENV-2026-03 lifted): a signal disposition is per PROCESS, so installing and restoring the
 * handlers around each image, as the NTS build does, would race between threads (one thread's
 * restore removes another's guard mid-load). Here they are installed ONCE, on the first load, and
 * stay; each thread has its own guard -- armed flag, jump buffer and alternate stack -- reached
 * through one initial-exec TLS pointer (a plain load, async-signal-safe, unlike a dynamic TLS
 * access). A fault in a thread that is not inside a load goes to the handler that was there before
 * Envelock's, as if Envelock had not been installed. MSHUTDOWN puts those handlers back. */
#  include <pthread.h>
#  include <stdlib.h>
typedef struct _envelock_bc_guard {
    sigjmp_buf jmp;
    volatile sig_atomic_t armed;
    char altstack[ENVELOCK_BC_ALTSTACK_SIZE];
} envelock_bc_guard_t;
static TSRM_TLS envelock_bc_guard_t *envelock_bc_guard TSRM_TLS_MODEL_ATTR;
static const int envelock_bc_signals[4] = {SIGSEGV, SIGBUS, SIGFPE, SIGILL};
static struct sigaction envelock_bc_previous[4];
static pthread_once_t envelock_bc_signals_once = PTHREAD_ONCE_INIT;
static int envelock_bc_signals_installed = 0;
static pthread_key_t envelock_bc_guard_key;

static void envelock_bc_fault_handler(int sig, siginfo_t *info, void *context)
{
    envelock_bc_guard_t *guard = envelock_bc_guard;
    int i;
    if (guard != NULL && guard->armed) {
        guard->armed = 0;
        siglongjmp(guard->jmp, 1);
    }
    for (i = 0; i < 4 && envelock_bc_signals[i] != sig; i++) {
    }
    if (i < 4) {
        const struct sigaction *previous = &envelock_bc_previous[i];
        if ((previous->sa_flags & SA_SIGINFO) && previous->sa_sigaction != NULL) {
            previous->sa_sigaction(sig, info, context);
            return;
        }
        if (!(previous->sa_flags & SA_SIGINFO) && previous->sa_handler == SIG_IGN) {
            return;
        }
        if (!(previous->sa_flags & SA_SIGINFO) && previous->sa_handler != SIG_DFL) {
            previous->sa_handler(sig);
            return;
        }
    }
    signal(sig, SIG_DFL);
    raise(sig);
}

static void envelock_bc_guard_free(void *guard)
{
    free(guard);
}

static void envelock_bc_install_signals(void)
{
    struct sigaction sa;
    int i;
    if (pthread_key_create(&envelock_bc_guard_key, envelock_bc_guard_free) != 0) {
        return;
    }
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = envelock_bc_fault_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = SA_SIGINFO | SA_NODEFER | SA_ONSTACK;
    for (i = 0; i < 4; i++) {
        sigaction(envelock_bc_signals[i], &sa, &envelock_bc_previous[i]);
    }
    envelock_bc_signals_installed = 1;
}

/* This thread's guard, created (and the process handlers installed) on its first load. NULL only if
 * the handlers could not be installed or the memory not allocated: the load is then refused. */
static envelock_bc_guard_t *envelock_bc_thread_guard(void)
{
    if (envelock_bc_guard == NULL) {
        envelock_bc_guard_t *guard;
        pthread_once(&envelock_bc_signals_once, envelock_bc_install_signals);
        if (!envelock_bc_signals_installed) {
            return NULL;
        }
        guard = calloc(1, sizeof(*guard));
        if (guard == NULL) {
            return NULL;
        }
        pthread_setspecific(envelock_bc_guard_key, guard);   /* freed when the thread ends */
        envelock_bc_guard = guard;
    }
    return envelock_bc_guard;
}

static void envelock_bc_uninstall_signals(void)
{
    int i;
    if (!envelock_bc_signals_installed) {
        return;
    }
    for (i = 0; i < 4; i++) {
        sigaction(envelock_bc_signals[i], &envelock_bc_previous[i], NULL);
    }
    /* No destructor may run into this module once it is unloaded; each live thread's guard is left
     * to the process exit (64 KB each). */
    pthread_key_delete(envelock_bc_guard_key);
    envelock_bc_signals_installed = 0;
}
# endif
#endif

#include "zend_compile.h"
#include "zend_stream.h"
#include "SAPI.h"            /* sapi_module: the ZTS emitter runs only in the CLI */
#include "zend_system_id.h"
#include "zend_extensions.h"
#include "zend_observer.h"
#include "zend_vm.h"
#include "zend_vm_opcodes.h"
#include "zend_gc.h"
#include "zend_constants.h"
#include "zend_execute.h"
#include "ext/standard/php_filestat.h"
#include "ext/standard/md5.h"

#include <string.h>
#if defined(__linux__) || defined(__APPLE__)
# include <sys/mman.h>
# include <unistd.h>
#endif

/* The adapted copy of zend_accelerator_util_funcs.c provides the checksum (and keeps zlib's
 * attribution comment attached to it). */
extern unsigned int zend_adler32(unsigned int checksum, unsigned char *buf, uint32_t len);

/* The metainfo record as it travels. The in-memory struct uses size_t, which is not portable;
 * on the wire every field is a fixed-width big-endian integer, so an image is never ambiguous
 * about the layout it was written with — even though the identity check already refuses any
 * build other than the one that produced it. */
#define ENVELOCK_BC_MAGIC      "ENVELBC1"
#define ENVELOCK_BC_WIRE_SIZE  80
#define ENVELOCK_BC_TAG_SIZE   4
#define ENVELOCK_BC_TAG        "EVB1"

/* Absolute offsets of the wire header. Single source of truth for the layout documented in
 * envelock_bc.h — the reader and the writer must never be allowed to drift apart. */
#define ENVELOCK_BC_OFF_MAGIC          4
#define ENVELOCK_BC_OFF_SYSTEM_ID      12
#define ENVELOCK_BC_SYSTEM_ID_SIZE     32
#define ENVELOCK_BC_OFF_COMPAT         44   /* 0 exact build, 1 minor version; 45..47 zero */
#define ENVELOCK_BC_OFF_MEM_SIZE       48
#define ENVELOCK_BC_OFF_STR_SIZE       56
#define ENVELOCK_BC_OFF_SCRIPT_OFFSET  64
#define ENVELOCK_BC_OFF_TIMESTAMP      72
#define ENVELOCK_BC_OFF_CHECKSUM       (ENVELOCK_BC_WIRE_SIZE - 4)

#define ENVELOCK_BC_PUT64(p, val) do { \
        uint64_t (v) = (uint64_t) (val); \
        (p)[0] = (unsigned char) (((v) >> 56) & 0xff); \
        (p)[1] = (unsigned char) (((v) >> 48) & 0xff); \
        (p)[2] = (unsigned char) (((v) >> 40) & 0xff); \
        (p)[3] = (unsigned char) (((v) >> 32) & 0xff); \
        (p)[4] = (unsigned char) (((v) >> 24) & 0xff); \
        (p)[5] = (unsigned char) (((v) >> 16) & 0xff); \
        (p)[6] = (unsigned char) (((v) >> 8) & 0xff); \
        (p)[7] = (unsigned char) ((v) & 0xff); \
    } while (0)

#define ENVELOCK_BC_GET64(p) \
    (((uint64_t) (p)[0] << 56) | ((uint64_t) (p)[1] << 48) | ((uint64_t) (p)[2] << 40) | \
     ((uint64_t) (p)[3] << 32) | ((uint64_t) (p)[4] << 24) | ((uint64_t) (p)[5] << 16) | \
     ((uint64_t) (p)[6] << 8) | ((uint64_t) (p)[7]))

#define ENVELOCK_BC_PUT32(p, v) do { \
        (p)[0] = (unsigned char) (((v) >> 24) & 0xff); \
        (p)[1] = (unsigned char) (((v) >> 16) & 0xff); \
        (p)[2] = (unsigned char) (((v) >> 8) & 0xff); \
        (p)[3] = (unsigned char) ((v) & 0xff); \
    } while (0)

#define ENVELOCK_BC_GET32(p) \
    (((uint32_t) (p)[0] << 24) | ((uint32_t) (p)[1] << 16) | \
     ((uint32_t) (p)[2] << 8) | ((uint32_t) (p)[3]))

/* Load stages, for the failure path: a failure while deserializing leaves nothing that points into
 * the buffer; one during install may have published functions and classes that do. */
#define ENVELOCK_BC_STAGE_DESERIALIZE 0
#define ENVELOCK_BC_STAGE_INSTALL     1

/* Pinned configuration: the persistence code sees "no SHM, no second-level file cache,
 * keep comments, always checksum". These are not INI entries on purpose — an Envelock image
 * must deserialize identically whatever the host has configured for OPcache. Set at MINIT and again
 * by every load and emit: under ZTS the shim globals are per thread, and a thread other than the
 * one that ran MINIT starts with them zeroed. */
static void envelock_bc_pin_directives(void)
{
    ZCG(accel_directives).save_comments = 1;
    ZCG(accel_directives).file_cache = NULL;
    ZCG(accel_directives).file_cache_consistency_checks = 1;
    ZCG(accel_directives).validate_timestamps = 0;
    ZCG(accel_directives).ignore_dups = 0;
}

void envelock_bc_startup(void)
{
#ifdef ZTS
    if (!envelock_bc_thread_globals()) {
        return;                    /* no memory: every later load/emit refuses (see below) */
    }
#endif
    memset(&envelock_ag, 0, sizeof(envelock_ag));
    memset(&envelock_sag, 0, sizeof(envelock_sag));
    envelock_bc_pin_directives();
    /* The translation table is NOT created here: a non-persistent zend_hash_init() allocates it on
     * the current request heap, and MINIT/MSHUTDOWN run outside any request. Upstream OPcache brackets each
     * persist with init/destroy for exactly this reason, and envelock_bc_emit_file does the same.
     * The arena, by contrast, is a mapping of its own and does belong to the module lifetime. */
}

void envelock_bc_shutdown(void)
{
    envelock_arena_destroy();
#if defined(ZTS) && !defined(PHP_WIN32)
    envelock_bc_uninstall_signals();
#endif
}

/* ------------------------------------------------------------------ engine state (BC-1)
 * A rejection must leave the engine exactly as it found it. Two things can unwind out of the middle
 * of a load: a zend_error_noreturn() raised by the deserializer's checks (a bailout, caught below),
 * and a fault caught by the guard (a longjmp/SEH unwind that skips every zend_end_try() in between).
 * The second used to leave EG(bailout) pointing into a dead stack frame, so the NEXT fatal error of
 * the request longjmp'ed into it (0xC0000409 on Windows). Snapshot what either can change and put
 * it back on every rejection. Scalars of engine-defined types are copied as bytes, so the snapshot
 * does not depend on the exact integer type a PHP version gives them. */
typedef struct _envelock_bc_engine_state {
    JMP_BUF *bailout;
    zend_execute_data *current_execute_data;
    zend_string *compiled_filename;
    zend_class_entry *active_class_entry;
    zend_class_entry *current_linking_class;
    unsigned char zend_lineno[8];
    unsigned char in_compilation[8];
    unsigned char unclean_shutdown[8];
    unsigned char memoize_mode[8];
    bool gc_protected;
} envelock_bc_engine_state;

#define ENVELOCK_BC_STASH(buf, lvalue)   memcpy((buf), &(lvalue), sizeof(lvalue))
#define ENVELOCK_BC_UNSTASH(lvalue, buf) memcpy(&(lvalue), (buf), sizeof(lvalue))

static void envelock_bc_save_state(envelock_bc_engine_state *state)
{
    state->bailout = EG(bailout);
    state->current_execute_data = EG(current_execute_data);
    state->compiled_filename = CG(compiled_filename);
    state->active_class_entry = CG(active_class_entry);
    state->current_linking_class = CG(current_linking_class);
    ENVELOCK_BC_STASH(state->zend_lineno, CG(zend_lineno));
    ENVELOCK_BC_STASH(state->in_compilation, CG(in_compilation));
    ENVELOCK_BC_STASH(state->unclean_shutdown, CG(unclean_shutdown));
    ENVELOCK_BC_STASH(state->memoize_mode, CG(memoize_mode));
    state->gc_protected = gc_protected();
}

static void envelock_bc_restore_state(const envelock_bc_engine_state *state)
{
    EG(bailout) = state->bailout;
    EG(current_execute_data) = state->current_execute_data;
    CG(compiled_filename) = state->compiled_filename;
    CG(active_class_entry) = state->active_class_entry;
    CG(current_linking_class) = state->current_linking_class;
    ENVELOCK_BC_UNSTASH(CG(zend_lineno), state->zend_lineno);
    ENVELOCK_BC_UNSTASH(CG(in_compilation), state->in_compilation);
    ENVELOCK_BC_UNSTASH(CG(unclean_shutdown), state->unclean_shutdown);
    ENVELOCK_BC_UNSTASH(CG(memoize_mode), state->memoize_mode);
    gc_protect(state->gc_protected);
}

/* ------------------------------------------------------------------ identity (BC-16)
 * The image used to carry zend_system_id. That id hashes, besides the build, which engine HOOKS the
 * process has installed (zend_ast_process, zend_compile_file, zend_execute_ex, zend_execute_internal,
 * zend_interrupt_function, user opcode handlers) — and the hooks differ between SAPIs of one and the
 * same build: the Windows CLI installs zend_interrupt_function for its Ctrl+C handler
 * (sapi_windows_set_ctrl_handler), php-cgi does not; on Linux a CLI with pcntl does, FPM does not. A
 * CLI-packed image could therefore NEVER load under php-cgi/FPM, the SAPIs it is packed for.
 *
 * None of those hooks changes how a deserialized program is laid out or dispatched: the handler of
 * every opline is re-selected by THIS process' VM (envelock_fc_set_handlers, which also applies this
 * process' user opcode handlers and observer state), internal functions are resolved at run time
 * (ZEND_COMPILE_IGNORE_INTERNAL_FUNCTIONS) and internal classes too (_IGNORE_INTERNAL_CLASSES). What
 * the layout DOES depend on is hashed here instead: the exact running PHP version, the Zend extension
 * build id (API number, NTS/TS, debug, compiler), the data model and the sizes of every structure the
 * image is made of, the VM kind and opcode range, and the number of op_array extension slots (each
 * op_array's run-time cache starts with one slot per handle; a different count would alias them). A
 * development (-dev) engine also gets its zend_system_id, which carries its build date. */
#define ENVELOCK_BC_IDENTITY_TAG "envelock-bytecode-identity/1"

/* Per thread under ZTS (each computes the same value; a shared lazy flag could be seen set before
 * the bytes it guards). [0] exact build, [1] the same with the version cut to MAJOR.MINOR. */
ZEND_TLS char envelock_bc_identity_hex[2][ENVELOCK_BC_SYSTEM_ID_SIZE];
ZEND_TLS bool envelock_bc_identity_ready[2];

/* The identity an image is bound to. minor = 0: the exact PHP build (the default). minor = 1
 * (pack --bytecode-compat minor): every fact of the exact identity -- Zend extension build id, data
 * layout, VM kind and opcode range, op_array extension slots -- but the PHP version cut to MAJOR.MINOR,
 * under a tag of its own, so an image packed with 8.3.6 also loads on 8.3.36. Between patch releases
 * of one minor the opcodes and the structures an image holds are the same (8.3.6 -> 8.3.36: identical
 * zend_vm_opcodes.h, zend_compile.h, zend_ast.h); the deserializer validates the image whatever its
 * mode. A -dev engine keeps its build date in both. */
static const char *envelock_bc_identity_for(int minor)
{
    minor = minor ? 1 : 0;
    if (!envelock_bc_identity_ready[minor]) {
        static const char hex[] = "0123456789abcdef";
        PHP_MD5_CTX context;
        unsigned char digest[16];
        char cut[32];
        const char *version = PHP_VERSION;
        zval *runtime = zend_get_constant_str("PHP_VERSION", sizeof("PHP_VERSION") - 1);
        uint32_t facts[] = {
            (uint32_t) sizeof(int), (uint32_t) sizeof(long), (uint32_t) sizeof(size_t),
            (uint32_t) sizeof(zend_long), (uint32_t) ZEND_MM_ALIGNMENT, (uint32_t) sizeof(void *),
            (uint32_t) sizeof(zval), (uint32_t) sizeof(Bucket), (uint32_t) sizeof(HashTable),
            (uint32_t) sizeof(zend_string), (uint32_t) sizeof(zend_op), (uint32_t) sizeof(zend_op_array),
            (uint32_t) sizeof(zend_class_entry), (uint32_t) sizeof(zend_property_info),
            (uint32_t) sizeof(zend_class_constant), (uint32_t) sizeof(zend_arg_info),
            (uint32_t) sizeof(envelock_persistent_script), (uint32_t) ZEND_VM_LAST_OPCODE,
            (uint32_t) zend_vm_kind(), (uint32_t) zend_op_array_extension_handles,
        };
        size_t i;

        if (runtime != NULL && Z_TYPE_P(runtime) == IS_STRING) {
            version = Z_STRVAL_P(runtime);
        }
        if (minor) {
            /* 8.3.36 becomes 8.3: up to the second dot (a version without one stays whole). */
            const char *dot = strchr(version, '.');
            size_t keep = strlen(version);
            if (dot != NULL && (dot = strchr(dot + 1, '.')) != NULL) {
                keep = (size_t) (dot - version);
            }
            if (keep >= sizeof(cut)) {
                keep = sizeof(cut) - 1;
            }
            memcpy(cut, version, keep);
            cut[keep] = '\0';
            version = cut;
        }
        PHP_MD5Init(&context);
        PHP_MD5Update(&context, ENVELOCK_BC_IDENTITY_TAG, sizeof(ENVELOCK_BC_IDENTITY_TAG));
        if (minor) {
            PHP_MD5Update(&context, "/minor", sizeof("/minor"));
        }
        PHP_MD5Update(&context, version, strlen(version) + 1);
        PHP_MD5Update(&context, ZEND_EXTENSION_BUILD_ID, sizeof(ZEND_EXTENSION_BUILD_ID));
        PHP_MD5Update(&context, facts, sizeof(facts));
        if (strstr(version, "-dev") != NULL) {
            PHP_MD5Update(&context, zend_system_id, sizeof(zend_system_id));
        }
        PHP_MD5Final(digest, &context);
        for (i = 0; i < sizeof(digest); i++) {
            envelock_bc_identity_hex[minor][2 * i] = hex[digest[i] >> 4];
            envelock_bc_identity_hex[minor][2 * i + 1] = hex[digest[i] & 0x0f];
        }
        envelock_bc_identity_ready[minor] = true;
    }
    return envelock_bc_identity_hex[minor];
}

static const char *envelock_bc_identity(void)
{
    return envelock_bc_identity_for(0);
}

/* What the next emits are bound to (envelock_bc_emit_set_compat); per thread, like the rest. */
ZEND_TLS int envelock_bc_emit_minor = 0;

void envelock_bc_emit_set_compat(int minor)
{
    envelock_bc_emit_minor = minor ? 1 : 0;
}

/* For the test-only diagnostics in envelock_bcpoc.c. */
void envelock_bc_identity_copy(char out[33])
{
    memcpy(out, envelock_bc_identity(), ENVELOCK_BC_SYSTEM_ID_SIZE);
    out[ENVELOCK_BC_SYSTEM_ID_SIZE] = '\0';
}

/* ------------------------------------------------------------------ serialization */

/* Serialize a persisted script into a freshly malloc'd image. Returns its size, or 0 on failure
 * (the caller must then refuse the file rather than fall back to shipping source silently). */
size_t envelock_bc_serialize(envelock_persistent_script *script, unsigned char **out)
{
    envelock_file_cache_metainfo info;
    unsigned char *image;

    if (script == NULL || script->mem == NULL || script->size == 0) {
        return 0;
    }
    /* The checksum covers the program with a 32-bit length (BC-18), and the loader refuses more. */
    if ((uint64_t) script->size > UINT32_MAX || script->size > SIZE_MAX - ENVELOCK_BC_WIRE_SIZE) {
        return 0;
    }
    memset(&info, 0, sizeof(info));
    image = (unsigned char *) malloc(ENVELOCK_BC_WIRE_SIZE + script->size);
    if (image == NULL) {
        return 0;
    }
    envelock_file_cache_serialize(script, &info, image + ENVELOCK_BC_WIRE_SIZE);

    memcpy(image, ENVELOCK_BC_TAG, ENVELOCK_BC_TAG_SIZE);
    memcpy(image + ENVELOCK_BC_OFF_MAGIC, info.magic, 8);
    /* The Envelock identity, not the SAPI-dependent zend_system_id the copy filled in (BC-16), and
     * the byte after it saying which one: 0 exact build, 1 minor version (--bytecode-compat minor). */
    memcpy(image + ENVELOCK_BC_OFF_SYSTEM_ID, envelock_bc_identity_for(envelock_bc_emit_minor),
           ENVELOCK_BC_SYSTEM_ID_SIZE);
    memset(image + ENVELOCK_BC_OFF_SYSTEM_ID + ENVELOCK_BC_SYSTEM_ID_SIZE, 0,
           ENVELOCK_BC_OFF_MEM_SIZE - ENVELOCK_BC_OFF_SYSTEM_ID - ENVELOCK_BC_SYSTEM_ID_SIZE);
    image[ENVELOCK_BC_OFF_COMPAT] = (unsigned char) envelock_bc_emit_minor;
    ENVELOCK_BC_PUT64(image + ENVELOCK_BC_OFF_MEM_SIZE, (uint64_t) info.mem_size);
    ENVELOCK_BC_PUT64(image + ENVELOCK_BC_OFF_STR_SIZE, (uint64_t) info.str_size);
    ENVELOCK_BC_PUT64(image + ENVELOCK_BC_OFF_SCRIPT_OFFSET, (uint64_t) info.script_offset);
    /* Reserved, and zero on the wire: envelock_bc_emit_file zeroes script->timestamp, so no
     * source mtime ever travels inside an artifact. */
    ENVELOCK_BC_PUT64(image + ENVELOCK_BC_OFF_TIMESTAMP, (uint64_t) info.timestamp);
    /* The checksum covers the image bytes only; the wire header is authenticated by the
     * Ed25519 signature of the container it travels in. */
    ENVELOCK_BC_PUT32(image + ENVELOCK_BC_OFF_CHECKSUM,
                      zend_adler32(1, image + ENVELOCK_BC_WIRE_SIZE, (uint32_t) info.mem_size));
    *out = image;
    return ENVELOCK_BC_WIRE_SIZE + script->size;
}

/* Deserialize an image IN PLACE: the buffer becomes the program's memory. The caller owns the
 * buffer and must keep it alive for as long as the returned script (and everything it points at)
 * is used — in Envelock that is the rest of the request (the loader allocates it as request
 * memory). */
/* CONSUMES ITS INPUT: deserializing rewrites the image in place — the map-ptr slots stop being
 * offsets and become pointers into this request, and the string flags and hashes are reset. An
 * image can therefore be deserialized ONCE. Measured, not inferred: the adler32 stored in the header
 * no longer matches the bytes after a first deserialize. Anything that wants to run the same image
 * again has to start from a pristine copy of it: the loader decrypts the file again on every
 * request (no image is kept across requests; the per-worker cache of the dropped objective O9
 * would have handed out such copies). */
envelock_persistent_script *envelock_bc_unserialize(unsigned char *image, size_t length)
{
    envelock_persistent_script *script;
    uint64_t mem_size, str_size, script_offset;
    uint32_t checksum;
    volatile bool ok = true;

    if (image == NULL || length <= ENVELOCK_BC_WIRE_SIZE) {
        return NULL;
    }
    if (memcmp(image, ENVELOCK_BC_TAG, ENVELOCK_BC_TAG_SIZE) != 0 ||
        memcmp(image + ENVELOCK_BC_OFF_MAGIC, ENVELOCK_BC_MAGIC, 8) != 0) {
        return NULL;
    }
    /* Version binding, before anything is dereferenced: a bytecode image is only valid for the
     * exact PHP build (and data layout) that produced it, whatever the SAPI (see the identity) -- or,
     * when its compat byte says so, for any build of that PHP minor with the same build id and
     * layout. Any other byte in the reserved word refuses the image (an older loader, which knows
     * neither, refuses a minor image too: its identity differs). */
    if (image[ENVELOCK_BC_OFF_COMPAT] > 1 || image[ENVELOCK_BC_OFF_COMPAT + 1] != 0 ||
        image[ENVELOCK_BC_OFF_COMPAT + 2] != 0 || image[ENVELOCK_BC_OFF_COMPAT + 3] != 0) {
        return NULL;
    }
    if (memcmp(image + ENVELOCK_BC_OFF_SYSTEM_ID, envelock_bc_identity_for(image[ENVELOCK_BC_OFF_COMPAT]),
               ENVELOCK_BC_SYSTEM_ID_SIZE) != 0) {
        return NULL;
    }
    mem_size = ENVELOCK_BC_GET64(image + ENVELOCK_BC_OFF_MEM_SIZE);
    str_size = ENVELOCK_BC_GET64(image + ENVELOCK_BC_OFF_STR_SIZE);
    script_offset = ENVELOCK_BC_GET64(image + ENVELOCK_BC_OFF_SCRIPT_OFFSET);
    checksum = ENVELOCK_BC_GET32(image + ENVELOCK_BC_OFF_CHECKSUM);
    /* mem_size: inside the buffer and representable in the 32-bit checksum length (BC-18).
     * script_offset: the WHOLE script record fits, at its natural alignment (BC-15). */
    if (mem_size == 0 || str_size != 0 ||
        mem_size > (uint64_t) (length - ENVELOCK_BC_WIRE_SIZE) ||
        mem_size > UINT32_MAX ||
        mem_size < sizeof(envelock_persistent_script) ||
        script_offset > mem_size - sizeof(envelock_persistent_script) ||
        script_offset % sizeof(void *) != 0) {
        return NULL;
    }
    if (zend_adler32(1, image + ENVELOCK_BC_WIRE_SIZE, (uint32_t) mem_size) != checksum) {
        return NULL;
    }

    script = (envelock_persistent_script *) (image + ENVELOCK_BC_WIRE_SIZE + script_offset);
    /* Process memory, not SHM: this flag drives the string GC rules in the deserializer. */
    script->corrupted = true;
    /* Internal audit (Nov 2026): the walk's bound is the header mem_size, validated and checksummed
     * above, passed in as a parameter and kept outside the image (BC-5); the record's own field is
     * re-anchored too, for whatever reads it after the walk. */
    script->size = (size_t) mem_size;
    /* Nothing is appended past the image any more (interned strings are refused), but ZCG(mem) keeps
     * pointing at its end, as in OPcache's own process-memory path. */
    ZCG(mem) = (void *) (image + ENVELOCK_BC_WIRE_SIZE + mem_size);

    zend_try {
        envelock_file_cache_unserialize(script, image + ENVELOCK_BC_WIRE_SIZE, (size_t) mem_size);
    } zend_catch {
        ok = false;
    } zend_end_try();
    envelock_file_cache_unserialize_cleanup();
    if (!ok) {
        return NULL;
    }
    /* The record is part of the buffer the walk rewrote: re-assert what the install step reads. */
    script->corrupted = true;
    script->mem = image + ENVELOCK_BC_WIRE_SIZE;
    script->size = (size_t) mem_size;
    return script;
}

/* ------------------------------------------------------------------ pack side */

/* Compile a real file and return its image. Mirrors opcache_compile_file(): the file is compiled
 * with the options a persistable script needs (no constant substitution, delayed binding, no
 * observers), the functions and classes it declares are moved out of the compiler's tables into
 * the script, and the resulting script is persisted into the arena and serialized.
 *
 * The source is compiled here and nowhere else: on the server this path never runs. */
/* Approximate bytes the arena needs to persist ONE op_array. The arena is a fixed bump mapping
 * (OPcache pre-computes the exact size in a calc pass; the layer has no calc pass), so it must be
 * sized up front for everything persisted, not just the top-level op_array — a class with many
 * methods has few top-level opcodes but thousands of method op_arrays. Deliberately generous. */
/* Bytes a literal zval serializes to, counting the CONTENTS of strings and (recursively) arrays.
 * A constant array literal (e.g. a charset table with tens of thousands of entries) or a long string
 * serializes to far more than one zval, so counting it as sizeof(zval) under-sizes the arena and the
 * writer runs past it. */
static size_t envelock_bc_zval_cost(const zval *z)
{
    size_t cost = sizeof(zval) + 32;

    if (Z_TYPE_P(z) == IS_STRING) {
        cost += ZSTR_LEN(Z_STR_P(z)) + 32;
    } else if (Z_TYPE_P(z) == IS_ARRAY) {
        zend_array *ht = Z_ARRVAL_P(z);       /* not const: 8.2's FOREACH macro drops the qualifier */
        zend_string *key;
        zval *val;

        cost += 256 + (size_t) zend_hash_num_elements(ht) * (sizeof(Bucket) + 48);
        ZEND_HASH_FOREACH_STR_KEY_VAL(ht, key, val) {
            if (key != NULL) {
                cost += ZSTR_LEN(key) + 24;
            }
            cost += envelock_bc_zval_cost(val);
        } ZEND_HASH_FOREACH_END();
    }
    return cost;
}

static size_t envelock_bc_op_array_cost(const zend_op_array *op)
{
    size_t cost = 2048;                                           /* struct, name, arg_info, misc */
    uint32_t i;

    cost += (size_t) op->last * (sizeof(zend_op) + 32);           /* opcodes */
    cost += (size_t) op->last_var * 48;                           /* CV names */
    for (i = 0; i < op->last_literal; i++) {                      /* literals, with their contents */
        cost += envelock_bc_zval_cost(&op->literals[i]);
    }
    return cost;
}

/* Size the arena from the whole script: the main op_array, every global user function, and every
 * method of every user class. Iterated with the same bucket walk envelock_script_persist uses.
 *
 * The structural walk below counts opcodes, CV names and literal contents, but NOT every byte the
 * persist writes (constant-expression AST, attribute arguments, type lists, doc comments, and the
 * property-hook op_arrays of PHP 8.4/8.5). Every one of those is source-derived, so its serialized
 * size is bounded by the source size times a small constant. `source_size` is therefore taken as a
 * floor: max(structural, source_size * 32) covers the cases the structural walk under-counts without
 * a version-specific traversal. The mapping is virtual (mmap / VirtualAlloc), so a generous bound
 * costs only address space; the arena refuses to overrun (BC-17) and a trailing guard page backs that
 * up, so a residual under-size fails the emit cleanly instead of shipping stray bytes. */
static size_t envelock_bc_estimate_arena(envelock_persistent_script *script, size_t source_size)
{
    size_t total = envelock_bc_op_array_cost(&script->script.main_op_array);
    size_t floor = source_size * 32;
    Bucket *p;

    ZEND_HASH_MAP_FOREACH_BUCKET(&script->script.function_table, p) {
        zend_function *fn = Z_PTR(p->val);
        if (fn != NULL && fn->type == ZEND_USER_FUNCTION) {
            total += envelock_bc_op_array_cost(&fn->op_array);
        }
    } ZEND_HASH_FOREACH_END();

    ZEND_HASH_MAP_FOREACH_BUCKET(&script->script.class_table, p) {
        zend_class_entry *ce;
        Bucket *m;

        if (Z_TYPE(p->val) == IS_ALIAS_PTR) {
            continue;
        }
        ce = Z_CE(p->val);
        if (ce == NULL || ce->type != ZEND_USER_CLASS) {
            continue;
        }
        total += 8192;                                           /* class: name, props, constants */
        ZEND_HASH_MAP_FOREACH_BUCKET(&ce->function_table, m) {
            zend_function *fn = Z_PTR(m->val);
            if (fn != NULL && fn->type == ZEND_USER_FUNCTION) {
                total += envelock_bc_op_array_cost(&fn->op_array);
            }
        } ZEND_HASH_FOREACH_END();
    } ZEND_HASH_FOREACH_END();

    if (total < floor) {
        total = floor;                                           /* source-derived bytes dominate */
    }
    return total * 2 + (4u << 20);                               /* 2x margin + 4 MB floor */
}

/* C-05: zend_get_call_op() emits DO_UCALL (and DO_FCALL_BY_NAME) only while zend_execute_ex is the
 * engine's own execute_ex; with any other value every call gets the generic DO_FCALL, which checks at
 * run time whether the callee is a user or an internal function. envelock_bc_emit_file installs this
 * pass-through for the length of the compile, so no image carries a DO_UCALL aimed at an internal
 * callee (and the loader rewrites any it meets anyway, envelock_fc_generic_call). It only forwards:
 * if anything ran while compiling it would behave exactly as without it. */
static void envelock_bc_compile_execute_ex(zend_execute_data *execute_data)
{
    execute_ex(execute_data);
}

#if defined(ENVELOCK_BCRUN)
/* TEST ONLY (ENVELOCK_BCRUN): compile without the pass-through above, exactly like the emitters before
 * C-05, so the suite can hand the LOADER an image that still hard-codes DO_UCALL and prove that the
 * deserializer makes it generic on its own. Never compiled into a pack-time or server loader. */
bool envelock_bc_test_legacy_call_ops = false;
#endif

/* H-09: reproducible images. Persist copies the compiler's structures into the (zeroed) arena whole,
 * padding included -- the 7 bytes after zend_class_entry.type, the 4 after a zend_type's mask in every
 * arg_info and property, the hole in a zend_ast_list, zend_early_binding's tail, and more -- and the
 * engine never writes those bytes. Measured with valgrind (VALGRIND_GET_VBITS over a finished image):
 * 68 runs of uninitialised bytes in one 16 KiB image, allocated by the compiler arena, zend_compile_params,
 * zend_ast_copy, zend_compile_enum_case and others; across two runs of the same file 154 bytes differed
 * (stale heap pointers, which ASLR changes), and they were whatever the request heap held before: bytes
 * of the previously packed file could end up in the next one's image. Rather than chase every padding
 * hole of every engine structure in four PHP versions, every allocation made while one file is compiled
 * comes back zeroed: the Zend heap gets pass-through handlers for that window that clear what they hand
 * out, and the free tail of the compiler arena is cleared before it. Only the requested size is cleared:
 * persist never copies past a structure's size, and the heap cannot report a block's size while custom
 * handlers are installed. Pack time only (the emitter); the server never compiles. */
#if PHP_VERSION_ID >= 80400
# define ENVELOCK_ZERO_DC ZEND_FILE_LINE_DC ZEND_FILE_LINE_ORIG_DC
# define ENVELOCK_ZERO_PREV_CC ZEND_FILE_LINE_RELAY_CC ZEND_FILE_LINE_ORIG_RELAY_CC
# define ENVELOCK_ZERO_MM_CC ZEND_FILE_LINE_RELAY_CC ZEND_FILE_LINE_ORIG_RELAY_CC
#else
# define ENVELOCK_ZERO_DC
# define ENVELOCK_ZERO_PREV_CC
# define ENVELOCK_ZERO_MM_CC ZEND_FILE_LINE_CC ZEND_FILE_LINE_EMPTY_CC
#endif
/* Pack side only (the emitter, never built under ZTS); thread-local all the same. */
ZEND_TLS zend_mm_heap *envelock_zero_heap = NULL;
ZEND_TLS bool envelock_zero_wrapping = false;   /* the heap already had custom handlers (USE_ZEND_ALLOC=0) */
ZEND_TLS void *(*envelock_zero_prev_malloc)(size_t ENVELOCK_ZERO_DC);
ZEND_TLS void (*envelock_zero_prev_free)(void * ENVELOCK_ZERO_DC);
ZEND_TLS void *(*envelock_zero_prev_realloc)(void *, size_t ENVELOCK_ZERO_DC);
#if PHP_VERSION_ID >= 80400
ZEND_TLS size_t (*envelock_zero_prev_gc)(void);
ZEND_TLS void (*envelock_zero_prev_shutdown)(bool, bool);
#endif

/* The size of every block handed out in the window, so that growing one with erealloc can zero the new
 * tail too (zend_declare_typed_property grows the default-property table that way, and only the value
 * of each new slot is written, not its u2). Open addressing on the address; an entry is overwritten
 * when its address is handed out again, so freed blocks need no deletion. A block from before the
 * window is unknown and its tail is left as it is. Plain malloc: this table must not go through the
 * handlers it serves. Freed at the end of the window. */
typedef struct _envelock_zero_slot { void *ptr; size_t size; } envelock_zero_slot;
ZEND_TLS envelock_zero_slot *envelock_zero_slots = NULL;
ZEND_TLS size_t envelock_zero_capacity = 0;   /* a power of two, or 0 when not tracking */
ZEND_TLS size_t envelock_zero_used = 0;

static size_t envelock_zero_hash(const void *ptr)
{
    return (size_t) (((uint64_t) (uintptr_t) ptr >> 3) * UINT64_C(0x9E3779B97F4A7C15));
}

static void envelock_zero_put(envelock_zero_slot *slots, size_t capacity, void *ptr, size_t size,
                              size_t *used)
{
    size_t i = envelock_zero_hash(ptr) & (capacity - 1);
    while (slots[i].ptr != NULL && slots[i].ptr != ptr) {
        i = (i + 1) & (capacity - 1);
    }
    if (slots[i].ptr == NULL) {
        (*used)++;
    }
    slots[i].ptr = ptr;
    slots[i].size = size;
}

static void envelock_zero_remember(void *ptr, size_t size)
{
    if (envelock_zero_capacity == 0 || ptr == NULL) {
        return;
    }
    if ((envelock_zero_used + 1) * 2 > envelock_zero_capacity) {
        size_t bigger = envelock_zero_capacity * 2, i, used = 0;
        envelock_zero_slot *grown = calloc(bigger, sizeof(*grown));
        if (grown == NULL) {                  /* stop tracking: tails are then left as they are */
            free(envelock_zero_slots);
            envelock_zero_slots = NULL;
            envelock_zero_capacity = 0;
            return;
        }
        for (i = 0; i < envelock_zero_capacity; i++) {
            if (envelock_zero_slots[i].ptr != NULL) {
                envelock_zero_put(grown, bigger, envelock_zero_slots[i].ptr, envelock_zero_slots[i].size, &used);
            }
        }
        free(envelock_zero_slots);
        envelock_zero_slots = grown;
        envelock_zero_capacity = bigger;
        envelock_zero_used = used;
    }
    envelock_zero_put(envelock_zero_slots, envelock_zero_capacity, ptr, size, &envelock_zero_used);
}

/* The size a block was handed out with in this window, or SIZE_MAX when it is not known. */
static size_t envelock_zero_size_of(const void *ptr)
{
    size_t i;
    if (envelock_zero_capacity == 0 || ptr == NULL) {
        return SIZE_MAX;
    }
    i = envelock_zero_hash(ptr) & (envelock_zero_capacity - 1);
    while (envelock_zero_slots[i].ptr != NULL) {
        if (envelock_zero_slots[i].ptr == ptr) {
            return envelock_zero_slots[i].size;
        }
        i = (i + 1) & (envelock_zero_capacity - 1);
    }
    return SIZE_MAX;
}

static void *envelock_zero_malloc(size_t size ENVELOCK_ZERO_DC)
{
    void *p = envelock_zero_wrapping
        ? envelock_zero_prev_malloc(size ENVELOCK_ZERO_PREV_CC)
        : _zend_mm_alloc(envelock_zero_heap, size ENVELOCK_ZERO_MM_CC);
    if (p != NULL) {
        memset(p, 0, size);
        envelock_zero_remember(p, size);
    }
    return p;
}

static void envelock_zero_free(void *p ENVELOCK_ZERO_DC)
{
    if (envelock_zero_wrapping) {
        envelock_zero_prev_free(p ENVELOCK_ZERO_PREV_CC);
    } else {
        _zend_mm_free(envelock_zero_heap, p ENVELOCK_ZERO_MM_CC);
    }
}

static void *envelock_zero_realloc(void *p, size_t size ENVELOCK_ZERO_DC)
{
    size_t old = p == NULL ? 0 : envelock_zero_size_of(p);
    void *q = envelock_zero_wrapping
        ? envelock_zero_prev_realloc(p, size ENVELOCK_ZERO_PREV_CC)
        : _zend_mm_realloc(envelock_zero_heap, p, size ENVELOCK_ZERO_MM_CC);
    if (q != NULL) {
        /* A new block (p NULL) or one handed out in this window: zero what it did not have before. */
        if (old != SIZE_MAX && size > old) {
            memset((char *) q + old, 0, size - old);
        }
        envelock_zero_remember(q, size);
    }
    return q;
}

/* Starts the zeroing window. False (and nothing changed) when it is already open, or when the heap has
 * custom handlers this cannot wrap. Every path out of the window must call envelock_zero_end(). */
static bool envelock_zero_begin(void)
{
    zend_mm_heap *heap = zend_mm_get_heap();
    if (envelock_zero_heap != NULL || heap == NULL) {
        return false;
    }
    envelock_zero_wrapping = zend_mm_is_custom_heap(heap);
    if (envelock_zero_wrapping) {
#if PHP_VERSION_ID >= 80400
        zend_mm_get_custom_handlers_ex(heap, &envelock_zero_prev_malloc, &envelock_zero_prev_free,
                                       &envelock_zero_prev_realloc, &envelock_zero_prev_gc,
                                       &envelock_zero_prev_shutdown);
#else
        zend_mm_get_custom_handlers(heap, &envelock_zero_prev_malloc, &envelock_zero_prev_free,
                                    &envelock_zero_prev_realloc);
#endif
        if (!envelock_zero_prev_malloc || !envelock_zero_prev_free || !envelock_zero_prev_realloc) {
            return false;
        }
    }
    envelock_zero_heap = heap;
    envelock_zero_used = 0;
    envelock_zero_slots = calloc(4096, sizeof(*envelock_zero_slots));
    envelock_zero_capacity = envelock_zero_slots != NULL ? 4096 : 0;
#ifndef ZEND_TRACK_ARENA_ALLOC
    if (CG(arena) != NULL && CG(arena)->end > CG(arena)->ptr) {
        memset(CG(arena)->ptr, 0, (size_t) (CG(arena)->end - CG(arena)->ptr));
    }
#endif
#if PHP_VERSION_ID >= 80400
    zend_mm_set_custom_handlers_ex(heap, envelock_zero_malloc, envelock_zero_free, envelock_zero_realloc,
                                   envelock_zero_wrapping ? envelock_zero_prev_gc : NULL,
                                   envelock_zero_wrapping ? envelock_zero_prev_shutdown : NULL);
#else
    zend_mm_set_custom_handlers(heap, envelock_zero_malloc, envelock_zero_free, envelock_zero_realloc);
#endif
    return true;
}

static void envelock_zero_end(void)
{
    zend_mm_heap *heap = envelock_zero_heap;
    if (heap == NULL) {
        return;
    }
    if (envelock_zero_wrapping) {
#if PHP_VERSION_ID >= 80400
        zend_mm_set_custom_handlers_ex(heap, envelock_zero_prev_malloc, envelock_zero_prev_free,
                                       envelock_zero_prev_realloc, envelock_zero_prev_gc,
                                       envelock_zero_prev_shutdown);
#else
        zend_mm_set_custom_handlers(heap, envelock_zero_prev_malloc, envelock_zero_prev_free,
                                    envelock_zero_prev_realloc);
#endif
    } else {
        zend_mm_set_custom_handlers(heap, NULL, NULL, NULL);
    }
    free(envelock_zero_slots);
    envelock_zero_slots = NULL;
    envelock_zero_capacity = 0;
    envelock_zero_used = 0;
    envelock_zero_heap = NULL;
    envelock_zero_wrapping = false;
}

int envelock_bc_emit_file(zend_file_handle *file_handle, unsigned char **image_out,
                          size_t *image_length, const char **error)
{
    /* volatile: set after the zend_try blocks below, and live across them (-Wclobbered). */
    envelock_persistent_script *volatile script = NULL;
    zend_op_array *volatile op_array = NULL;
    uint32_t orig_functions_count, orig_class_count;
    zend_op_array *orig_active_op_array;
    uint32_t orig_compiler_options;
    uint32_t orig_rtd_key_counter;
    void (*orig_execute_internal)(zend_execute_data *execute_data, zval *return_value);
    void (*orig_execute_ex)(zend_execute_data *execute_data);
    volatile bool compile_bailed = false;
    size_t length;

    *image_out = NULL;
    *image_length = 0;

#ifdef ZTS
    /* While it compiles, the emitter swaps zend_execute_ex and zend_execute_internal, which are
     * process-wide: every thread of a threaded server runs through them. So under ZTS it runs only in
     * the command-line PHP, whose one thread is the only one (what pack runs). A thread-safe build
     * still needs it: a ZTS loader accepts only images compiled by a ZTS PHP of the same build. */
    if (sapi_module.name == NULL || strcmp(sapi_module.name, "cli") != 0) {
        *error = "the bytecode emitter of a thread-safe PHP runs only in its command-line PHP";
        return FAILURE;
    }
    if (!envelock_bc_thread_globals()) {
        *error = "out of memory";
        return FAILURE;
    }
#endif
    if (file_handle->type == ZEND_HANDLE_FILENAME &&
        zend_stream_open_function(file_handle) != SUCCESS) {
        *error = "cannot open the file";
        return FAILURE;
    }

    orig_active_op_array = CG(active_op_array);
    orig_functions_count = CG(function_table)->nNumUsed;
    orig_class_count = CG(class_table)->nNumUsed;

    orig_compiler_options = CG(compiler_options);
    CG(compiler_options) |= ZEND_COMPILE_HANDLE_OP_ARRAY;
    CG(compiler_options) |= ZEND_COMPILE_DELAYED_BINDING;
    CG(compiler_options) |= ZEND_COMPILE_NO_CONSTANT_SUBSTITUTION;
    CG(compiler_options) |= ZEND_COMPILE_IGNORE_OTHER_FILES;
    CG(compiler_options) |= ZEND_COMPILE_IGNORE_OBSERVER;
    /* The image must not depend on any extension being loaded later: a class baked into the
     * inheritance chain by pointer would dangle on a host without that extension. */
    CG(compiler_options) |= ZEND_COMPILE_IGNORE_INTERNAL_CLASSES;
    /* Same for functions (BC-10): without this a call to an internal function is compiled to
     * INIT_FCALL (or a frameless call, or a specialised opcode), which assumes the function exists
     * because it did at compile time. An image packed where mbstring was loaded then crashed a server
     * without it on the first mb_strlen(). Resolved by name at run time instead, it is a clean
     * "Call to undefined function" there. */
    CG(compiler_options) |= ZEND_COMPILE_IGNORE_INTERNAL_FUNCTIONS;
    /* Constants the engine marks CONST_NO_FILE_CACHE (PHP_SAPI, PHP_BINARY) describe the PROCESS,
     * not the build: never fold the packer's values into the image (BC-16). */
    CG(compiler_options) |= ZEND_COMPILE_WITH_FILE_CACHE;
    /* Nor any other persistent constant: their values belong to the HOST that runs the image
     * (PHP_OS_FAMILY packed on macOS and run on Linux, PHP_WINDOWS_VERSION_BUILD, ICONV_VERSION and
     * LIBXML_LOADED_VERSION of the host's libraries, PHP_BINDIR/PHP_EXTENSION_DIR of another distro's
     * build, constants of an extension the server lacks), and the build id the image is bound to does
     * not cover them. They were folded at pack time, so valid code silently read the packer's values
     * (audit 2026-11-17). OPcache's own file cache sets the same flag (php-src bug #79568). */
    CG(compiler_options) |= ZEND_COMPILE_NO_PERSISTENT_CONSTANT_SUBSTITUTION;
    /* Compile as if an execute_internal hook were installed. The compiler then emits no frameless
     * calls (ZEND_FRAMELESS_ICALL_*: an index into a process table the deserializer cannot bound,
     * produced for unqualified calls in a namespace even under IGNORE_INTERNAL_FUNCTIONS) and no
     * DO_ICALL, which skips whatever execute_internal hook the SERVER has. The image therefore does
     * not depend on the packer's hooks (BC-16), and the loader can refuse frameless opcodes outright
     * (BC-12). execute_internal is the engine's own default, so anything run while compiling behaves
     * exactly as without the hook. */
    orig_execute_internal = zend_execute_internal;
    if (zend_execute_internal == NULL) {
        zend_execute_internal = execute_internal;
    }
    /* And with a pass-through zend_execute_ex (C-05): no DO_UCALL / DO_FCALL_BY_NAME either, only the
     * generic DO_FCALL. Under IGNORE_INTERNAL_FUNCTIONS the compiler otherwise emits DO_UCALL for an
     * INTERNAL static method it resolved (PHP 8.3.6 resolves DateTime::createFromFormat despite
     * IGNORE_INTERNAL_CLASSES), and that call crashed the server at execution. */
    orig_execute_ex = zend_execute_ex;
    if (zend_execute_ex == execute_ex
#if defined(ENVELOCK_BCRUN)
        && !envelock_bc_test_legacy_call_ops
#endif
        ) {
        zend_execute_ex = envelock_bc_compile_execute_ex;
    }
    /* The engine's own compile_file, not the zend_compile_file hook chain: with OPcache caching in the
     * packing PHP (opcache.enable_cli=1) the chain returned op_arrays, functions and classes living in
     * OPcache's SHARED memory, which persist then freed as if they were request memory -- heap
     * corruption or a crash on every file at pack time (audit 2026-11-17). The source compiled here
     * is a plain file, so no other hook has anything to do with it. */
    (void) envelock_zero_begin();          /* H-09: everything allocated until envelock_zero_end() is zeroed */
    /* H-09, the last per-process input: the compiler numbers every runtime definition key (closures,
     * anonymous classes, delayed early binding) from a process-wide counter, so a file's image depended
     * on how many files the packer had compiled before it. A key also holds the file's path and line,
     * so numbering each file from 0 cannot make two files' keys collide; the counter is put back after. */
    orig_rtd_key_counter = CG(rtd_key_counter);
    CG(rtd_key_counter) = 0;
    zend_try {
        op_array = compile_file(file_handle, ZEND_INCLUDE);
    } zend_catch {
        compile_bailed = true;
    } zend_end_try();
    CG(rtd_key_counter) = orig_rtd_key_counter;
    zend_execute_ex = orig_execute_ex;
    zend_execute_internal = orig_execute_internal;
    CG(compiler_options) = orig_compiler_options;
    CG(active_op_array) = orig_active_op_array;
    if (compile_bailed) {
        /* A compile-time fatal: let it end the request, with the engine's options put back. */
        envelock_zero_end();
        _zend_bailout("envelock_bc.c", __LINE__);
    }

    if (op_array == NULL) {
        envelock_zero_end();
        *error = "compilation failed";
        return FAILURE;
    }

    {
        /* The script and its early-binding list are persisted too, so they are built inside the
         * window; an out-of-memory bail-out here closes it before ending the request. */
        volatile bool build_bailed = false;
        envelock_persistent_script *volatile built = NULL;
        zend_try {
            envelock_persistent_script *fresh = envelock_create_script();
            if (fresh != NULL) {
                fresh->script.main_op_array = *op_array;
                envelock_move_user_functions(CG(function_table),
                                             CG(function_table)->nNumUsed - orig_functions_count,
                                             &fresh->script);
                envelock_move_user_classes(CG(class_table),
                                           CG(class_table)->nNumUsed - orig_class_count, &fresh->script);
                envelock_build_delayed_early_binding_list(fresh);
                fresh->num_warnings = 0;
                fresh->warnings = NULL;
                fresh->timestamp = 0;
                fresh->script.filename = file_handle->opened_path
                    ? zend_string_copy(file_handle->opened_path)
                    : zend_string_copy(file_handle->filename);
                zend_string_hash_val(fresh->script.filename);
            }
            built = fresh;
        } zend_catch {
            build_bailed = true;
        } zend_end_try();
        envelock_zero_end();
        if (build_bailed) {
            _zend_bailout("envelock_bc.c", __LINE__);
        }
        script = built;
    }
    if (script == NULL) {
        destroy_op_array(op_array);
        efree(op_array);
        *error = "out of memory";
        return FAILURE;
    }
    efree(op_array);

    /* Persist into the arena (for_shm = 0: process memory), then serialize out of it. The
     * translation table lives exactly as long as the persist: it is allocated on this request's
     * heap, so it must be destroyed here and not at module shutdown. */
    size_t source_size = 0;
    {
        /* Floor the arena at the source size (see envelock_bc_estimate_arena): bounds the
         * source-derived bytes the structural walk does not count. Best-effort — if the stat fails
         * the structural estimate and the arena's own refusal still apply. */
        zend_stat_t st;
        zend_string *src_path = file_handle->opened_path
            ? file_handle->opened_path : file_handle->filename;
        if (src_path != NULL && zend_stat(ZSTR_VAL(src_path), &st) == 0 && st.st_size > 0) {
            source_size = (size_t) st.st_size;
        }
    }
    envelock_xlat_init();
    envelock_arena_init(envelock_bc_estimate_arena(script, source_size));
    if (envelock_arena_base() == NULL) {
        envelock_xlat_destroy();
        *error = "out of memory for the persistence arena";
        return FAILURE;
    }
    ZCSG(map_ptr_last) = CG(map_ptr_last);
    {
        /* The arena is fail-closed (BC-17): when the estimate is too small it does not return NULL
         * into code that dereferences it, it bails out of the persist. Catch that here and refuse the
         * file. The script is then half moved into the arena; its request-heap leftovers are reclaimed
         * at the end of the request, so nothing of it is touched again. */
        envelock_bc_engine_state state;
        envelock_persistent_script *volatile persisted = NULL;
        volatile bool persist_failed = false;

        envelock_bc_save_state(&state);
        zend_try {
            persisted = envelock_script_persist(script, 0);
        } zend_catch {
            persist_failed = true;
        } zend_end_try();
        if (persist_failed || persisted == NULL) {
            if (persist_failed) {
                envelock_bc_restore_state(&state);
            }
            ZCG(current_persistent_script) = NULL;
            envelock_xlat_destroy();
            envelock_arena_reset();
            *error = envelock_arena_exhausted()
                ? "the persistence arena is too small for this file (refused rather than truncated)"
                : "persistence failed";
            return FAILURE;
        }
        script = persisted;
    }
    /* Never serialize past what the arena really holds: on a host without a guard page an overrun
     * would otherwise copy unrelated heap bytes into the shipped image. */
    if (!envelock_arena_ok()) {
        envelock_xlat_destroy();
        envelock_arena_reset();
        *error = "the persistence arena overflowed (refused rather than shipped)";
        return FAILURE;
    }
    script->size = envelock_arena_used();
    length = envelock_bc_serialize(script, image_out);
    envelock_xlat_destroy();
    envelock_arena_reset();
    if (length == 0) {
        *error = "serialization failed";
        return FAILURE;
    }
    *image_length = length;
    return SUCCESS;
}

/* ------------------------------------------------------------------ server side */

/* Turn an image into a runnable op_array. The image buffer must stay alive for the life of the
 * returned op_array (it holds every structure the program points at), which is why the caller
 * allocates it as request memory rather than on the stack. */
static zend_op_array *envelock_bc_load_image_inner(unsigned char *image, size_t length,
                                                   volatile int *stage)
{
    envelock_persistent_script *script = envelock_bc_unserialize(image, length);

    if (script == NULL) {
        return NULL;
    }
    /* From here on, functions and classes are published into the engine's tables. */
    *stage = ENVELOCK_BC_STAGE_INSTALL;
    ZCSG(map_ptr_last) = CG(map_ptr_last);
    /* from_shared_memory = 1: the script outlives the call, so the loader must NOT free it. The
     * other value makes envelock_load_script() call envelock_free_script(), which efrees a struct
     * that lives in the image mapping — a guaranteed heap corruption. The flag also registers
     * __COMPILER_HALT_OFFSET__ and grows the map-ptr table, both of which we want. */
    {
        /* A normally-compiled file arms the auto-globals ($_SERVER, $_GET, ...) the first time the
         * compiler sees each one, so the engine populates them for the request. A deserialized
         * op_array never passes through that step: if the first use of an auto-global in a request
         * comes from bytecode inside a function, it would read as null (e.g. a function that does
         * array_merge($defaults, $_SERVER) before anything else reads $_SERVER). Arm the standard set
         * here, the same restoration OPcache performs from ping_auto_globals_mask when it loads a
         * script. */
        zend_op_array *envelock_loaded = envelock_load_script(script, 1);

        if (envelock_loaded != NULL) {
            zend_is_auto_global_str(ZEND_STRL("_SERVER"));
            zend_is_auto_global_str(ZEND_STRL("_GET"));
            zend_is_auto_global_str(ZEND_STRL("_POST"));
            zend_is_auto_global_str(ZEND_STRL("_COOKIE"));
            zend_is_auto_global_str(ZEND_STRL("_FILES"));
            zend_is_auto_global_str(ZEND_STRL("_ENV"));
            zend_is_auto_global_str(ZEND_STRL("_REQUEST"));
            zend_is_auto_global_str(ZEND_STRL("_SESSION"));
        }
        return envelock_loaded;
    }
}

/* Inside the guard: a bailout (zend_error_noreturn) is caught here, so it can never unwind through
 * the guard with the signal handlers still armed (BC-2). Deserializer rejections are bailouts that
 * envelock_bc_unserialize has already turned into NULL; what reaches this catch is a genuine fatal of
 * the install step (a redeclared class, an inheritance error, memory_limit, an autoloader's fatal),
 * which the caller re-raises once the guard is down. */
static zend_op_array *envelock_bc_guarded(unsigned char *image, size_t length, volatile int *stage,
                                          volatile int *bailed)
{
    zend_op_array *volatile result = NULL;

    zend_try {
        result = envelock_bc_load_image_inner(image, length, stage);
    } zend_catch {
        *bailed = 1;
        result = NULL;
    } zend_end_try();
    return result;
}

#ifdef PHP_WIN32
/* Only the exceptions a wild access or a runaway recursion raise (BC-13). Anything else (a C++
 * exception, a breakpoint, a fail-fast) is not ours to swallow. */
static int envelock_bc_seh_filter(unsigned long code)
{
    switch (code) {
        case EXCEPTION_ACCESS_VIOLATION:
        case EXCEPTION_IN_PAGE_ERROR:
        case EXCEPTION_ARRAY_BOUNDS_EXCEEDED:
        case EXCEPTION_DATATYPE_MISALIGNMENT:
        case EXCEPTION_ILLEGAL_INSTRUCTION:
        case EXCEPTION_PRIV_INSTRUCTION:
        case EXCEPTION_INT_DIVIDE_BY_ZERO:
        case EXCEPTION_INT_OVERFLOW:
        case EXCEPTION_STACK_OVERFLOW:
            return EXCEPTION_EXECUTE_HANDLER;
        default:
            return EXCEPTION_CONTINUE_SEARCH;
    }
}
#endif

/* ---------------------------------------------------------------- failed install (BC-7)
 * A failure after functions and classes were published leaves entries in the engine's tables that
 * point into the buffer the caller is about to give back. Drop every entry that references it: a
 * function whose struct or opcodes live there, a class whose entry or (for a lazily bound copy) whose
 * file name does. The buckets are emptied in place and the hash index rebuilt WITHOUT compaction,
 * because compiled code elsewhere may cache bucket positions of the function table. */
static zend_always_inline bool envelock_bc_in(const void *p, const unsigned char *lo, size_t span)
{
    return (const unsigned char *) p >= lo && (const unsigned char *) p < lo + span;
}

static void envelock_bc_drop_entries(HashTable *ht, const unsigned char *lo, size_t span, bool classes)
{
    uint32_t i;
    bool dropped = false;

    for (i = 0; i < ht->nNumUsed; i++) {
        Bucket *p = ht->arData + i;
        void *ptr;
        bool ours;

        if (Z_TYPE(p->val) != IS_PTR && Z_TYPE(p->val) != IS_ALIAS_PTR) {
            continue;
        }
        ptr = Z_PTR(p->val);
        if (ptr == NULL) {
            continue;
        }
        if (envelock_bc_in(ptr, lo, span)) {
            ours = true;
        } else if (classes) {
            zend_class_entry *ce = (zend_class_entry *) ptr;
            ours = ce->type == ZEND_USER_CLASS && envelock_bc_in(ce->info.user.filename, lo, span);
        } else {
            zend_function *fn = (zend_function *) ptr;
            ours = fn->type == ZEND_USER_FUNCTION && envelock_bc_in(fn->op_array.opcodes, lo, span);
        }
        if (ours) {
            ZVAL_UNDEF(&p->val);
            ht->nNumOfElements--;
            dropped = true;
        }
    }
    if (!dropped) {
        return;
    }
    while (ht->nNumUsed > 0 && Z_TYPE(ht->arData[ht->nNumUsed - 1].val) == IS_UNDEF) {
        ht->nNumUsed--;
    }
    if (ht->nInternalPointer > ht->nNumUsed) {
        ht->nInternalPointer = ht->nNumUsed;
    }
    memset(&HT_HASH(ht, ht->nTableMask), 0xff, HT_HASH_SIZE(ht->nTableMask));
    for (i = 0; i < ht->nNumUsed; i++) {
        Bucket *p = ht->arData + i;
        uint32_t nIndex;

        if (Z_TYPE(p->val) == IS_UNDEF) {
            continue;
        }
        nIndex = (uint32_t) p->h | ht->nTableMask;
        Z_NEXT(p->val) = HT_HASH(ht, nIndex);
        HT_HASH(ht, nIndex) = HT_IDX_TO_HASH(i);
    }
}

static void envelock_bc_rollback(const unsigned char *buffer, size_t span)
{
    envelock_bc_drop_entries(EG(function_table), buffer, span, false);
    envelock_bc_drop_entries(EG(class_table), buffer, span, true);
}

/* Public entry: turn an image into a runnable op_array, under the crash-safety guard, so ANY wild
 * access while deserializing OR installing the program becomes a clean NULL (which the loader reports
 * as "image does not match this build") instead of killing the worker.
 *
 *   image/length  the image; the buffer is length + slack bytes, the slack zero-filled.
 *   slack         CHECKED (BC-15): below ENVELOCK_BC_SLACK the image is refused. The deserializer
 *                 no longer reads past `length` at all; the margin is kept as a contract.
 *   retain        out, may be NULL: on failure, 1 when the install step had started. Then the
 *                 caller must NOT free or scrub the buffer before the end of the request: the
 *                 entries published so far are rolled back, but an observer extension, the CE
 *                 cache of a lazily bound class or a failed autoload may still hold a pointer into
 *                 it. 0: nothing references the buffer, cleanse and free it at will.
 *
 * A genuine PHP fatal raised while installing (redeclared class, inheritance error, memory_limit)
 * is NOT turned into a rejection: once the guard is down it continues as the bailout it is. */
zend_op_array *envelock_bc_load_image_ex(unsigned char *image, size_t length, size_t slack,
                                         int *retain)
{
    envelock_bc_engine_state state;
    zend_op_array *volatile result = NULL;
    volatile int stage = ENVELOCK_BC_STAGE_DESERIALIZE;
    volatile int bailed = 0;
    volatile int faulted = 0;

    if (retain != NULL) {
        *retain = 0;
    }
    if (image == NULL || slack < ENVELOCK_BC_SLACK || length > SIZE_MAX - slack) {
        return NULL;
    }
#ifdef ZTS
    if (!envelock_bc_thread_globals()) {      /* this thread's shim globals (first image on it) */
        return NULL;
    }
#endif
    envelock_bc_save_state(&state);
    envelock_bc_pin_directives();
#ifdef PHP_WIN32
    {
        volatile unsigned long code = 0;

        __try {
            result = envelock_bc_guarded(image, length, &stage, &bailed);
        } __except (envelock_bc_seh_filter(code = GetExceptionCode())) {
            result = NULL;
            faulted = 1;
        }
        if (faulted && code == EXCEPTION_STACK_OVERFLOW) {
            /* Re-arm the guard page the overflow consumed, or the next one kills the process. */
            _resetstkoflw();
        }
    }
#else
# ifdef ZTS
    {
        /* As below, with this thread's own guard; the handlers themselves are installed once for the
         * process (envelock_bc_thread_guard). Only the alternate stack, which is per thread, is set
         * and restored around the outermost load. */
        envelock_bc_guard_t *guard = envelock_bc_thread_guard();
        if (guard == NULL) {
            envelock_bc_restore_state(&state);
            return NULL;
        }
        {
            int nested = guard->armed;
            sigjmp_buf outer_jmp;
            stack_t ss, old_ss;

            memset(&old_ss, 0, sizeof(old_ss));
            if (nested) {
                memcpy(&outer_jmp, &guard->jmp, sizeof(sigjmp_buf));
            } else {
                ss.ss_sp = guard->altstack;
                ss.ss_size = sizeof(guard->altstack);
                ss.ss_flags = 0;
                sigaltstack(&ss, &old_ss);
            }
            if (sigsetjmp(guard->jmp, 1) == 0) {
                guard->armed = 1;
                result = envelock_bc_guarded(image, length, &stage, &bailed);
            } else {
                result = NULL;          /* a wild read/write (or stack overflow) faulted: reject */
                faulted = 1;
            }
            if (nested) {
                memcpy(&guard->jmp, &outer_jmp, sizeof(sigjmp_buf));
                guard->armed = 1;
            } else {
                guard->armed = 0;
                sigaltstack(&old_ss, NULL);
            }
        }
    }
# else
    {
        /* A load can nest (an autoloader run by the install step includes another bytecode file):
         * the inner one keeps the outer's handlers and alternate stack and swaps in its own jump
         * buffer, so a fault is always caught by the innermost load, as SEH does on Windows. */
        int nested = envelock_bc_fault_armed;
        sigjmp_buf outer_jmp;
        struct sigaction sa, old_segv, old_bus, old_fpe, old_ill;
        stack_t ss, old_ss;

        memset(&old_segv, 0, sizeof(old_segv));
        memset(&old_bus, 0, sizeof(old_bus));
        memset(&old_fpe, 0, sizeof(old_fpe));
        memset(&old_ill, 0, sizeof(old_ill));
        memset(&old_ss, 0, sizeof(old_ss));
        if (nested) {
            memcpy(&outer_jmp, &envelock_bc_fault_jmp, sizeof(sigjmp_buf));
        } else {
            ss.ss_sp = envelock_bc_altstack;
            ss.ss_size = sizeof(envelock_bc_altstack);
            ss.ss_flags = 0;
            sigaltstack(&ss, &old_ss);
            sa.sa_handler = envelock_bc_fault_handler;
            sigemptyset(&sa.sa_mask);
            sa.sa_flags = SA_NODEFER | SA_ONSTACK;
            sigaction(SIGSEGV, &sa, &old_segv);
            sigaction(SIGBUS, &sa, &old_bus);
            sigaction(SIGFPE, &sa, &old_fpe);
            sigaction(SIGILL, &sa, &old_ill);
        }
        if (sigsetjmp(envelock_bc_fault_jmp, 1) == 0) {
            envelock_bc_fault_armed = 1;
            result = envelock_bc_guarded(image, length, &stage, &bailed);
        } else {
            result = NULL;              /* a wild read/write (or stack overflow) faulted: reject */
            faulted = 1;
        }
        if (nested) {
            memcpy(&envelock_bc_fault_jmp, &outer_jmp, sizeof(sigjmp_buf));
            envelock_bc_fault_armed = 1;
        } else {
            envelock_bc_fault_armed = 0;
            sigaction(SIGSEGV, &old_segv, NULL);
            sigaction(SIGBUS, &old_bus, NULL);
            sigaction(SIGFPE, &old_fpe, NULL);
            sigaction(SIGILL, &old_ill, NULL);
            sigaltstack(&old_ss, NULL);
        }
    }
# endif
#endif
    if (bailed) {
        /* The guard is down and EG(bailout) is the caller's again (zend_end_try restored it). */
        _zend_bailout("envelock_bc.c", __LINE__);
    }
    if (result == NULL) {
        if (faulted) {
            /* the walk's bookkeeping may be half-built: forget it, the request heap reclaims it */
            envelock_file_cache_unserialize_abandon();
        } else {
            envelock_file_cache_unserialize_cleanup();
        }
        envelock_bc_restore_state(&state);
        if (stage == ENVELOCK_BC_STAGE_INSTALL) {
            envelock_bc_rollback(image, length + slack);
            if (retain != NULL) {
                *retain = 1;
            }
        }
    }
    return result;
}

/* Compatible entry for callers that allocate the documented ENVELOCK_BC_SLACK past the image and do
 * not ask whether the buffer may still be referenced. Prefer envelock_bc_load_image_ex(). */
zend_op_array *envelock_bc_load_image(unsigned char *image, size_t length)
{
    return envelock_bc_load_image_ex(image, length, ENVELOCK_BC_SLACK, NULL);
}

/* Keep a deserialized image out of core dumps. The op_array the caller receives points into it,
 * so the mapping lives for the whole process and is never freed. Exported because the loader has
 * one uncached path of its own that needs the same marking. */
void envelock_bc_keep(unsigned char *image, size_t length)
{
#if defined(__linux__) || defined(__APPLE__)
    long page = sysconf(_SC_PAGESIZE);
    size_t span;

    if (page <= 0) {
        return;
    }
    /* Round the start down and the length up: madvise() rejects an unaligned start with EINVAL. */
    span = (((uintptr_t) image & ((uintptr_t) page - 1)) + length + (size_t) page - 1)
        & ~((size_t) page - 1);
    ENVELOCK_DONTDUMP((void *) ((uintptr_t) image & ~((uintptr_t) page - 1)), span);
#else
    (void) image;
    (void) length;
#endif
}

zend_op_array *envelock_bc_adopt(unsigned char *buffer, size_t length, size_t slack)
{
    zend_op_array *op_array;
    int retain = 0;

    if (buffer == NULL) {
        return NULL;
    }
    op_array = envelock_bc_load_image_ex(buffer, length, slack, &retain);
    if (op_array == NULL) {
        if (retain) {
            /* The install had started: something may still point into the buffer (BC-7). It is
             * malloc'd for the process, so leaking it is the safe answer. */
            envelock_bc_keep(buffer, length + slack);
        } else {
            free(buffer);
        }
        return NULL;
    }
    envelock_bc_keep(buffer, length + slack);
    return op_array;
}
