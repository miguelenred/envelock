/* Thread stress for the bytecode layer under ZTS: N threads of one process, each running R requests
 * of the embed SAPI against the same protected entry script. Every request must print exactly
 * "OK <n>\n" (the script checks its own results); anything else -- a wrong value, a refusal, a fatal
 * error -- counts as a failure. A crash takes the whole process down, which the driver sees.
 *
 * Usage: stress <script> <threads> <requests>   (the ini comes from the php.ini $PHPRC names) */
#include <sapi/embed/php_embed.h>
#include <main/php_main.h>
#include <main/SAPI.h>
#include <Zend/zend_stream.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char *script;
static int requests;
static long ok_count, bad_count, start_failures;

/* Output of every thread goes through here: count the verdict lines. One request writes its whole
 * verdict in one echo; partial chunks are not expected from the test script. */
static size_t stress_ub_write(const char *str, size_t len)
{
    if (len >= 3 && memcmp(str, "OK ", 3) == 0) {
        __atomic_add_fetch(&ok_count, 1, __ATOMIC_RELAXED);
    } else {
        __atomic_add_fetch(&bad_count, 1, __ATOMIC_RELAXED);
        fwrite(str, 1, len > 300 ? 300 : len, stderr);
        fputc('\n', stderr);
    }
    return len;
}

static void *worker(void *arg)
{
    int i;
    (void) arg;
    (void) ts_resource(0);
    for (i = 0; i < requests; i++) {
        zend_file_handle handle;
        if (php_request_startup() == FAILURE) {
            __atomic_add_fetch(&start_failures, 1, __ATOMIC_RELAXED);
            continue;
        }
        zend_stream_init_filename(&handle, script);
        php_execute_script(&handle);
        zend_destroy_file_handle(&handle);
        php_request_shutdown(NULL);
    }
    ts_free_thread();
    return NULL;
}

int main(int argc, char **argv)
{
    int threads, i;
    pthread_t *ids;
    if (argc != 4) {
        fprintf(stderr, "usage: %s <script> <threads> <requests>\n", argv[0]);
        return 2;
    }
    script = argv[1];
    threads = atoi(argv[2]);
    requests = atoi(argv[3]);
    /* The ini comes from the php.ini $PHPRC names: php_embed_init() replaces ini_entries with its own
     * fixed settings, so an extension named there was never loaded (the first CI run counted no output
     * at all, ok=0 bad=0). */
    php_embed_module.ub_write = stress_ub_write;
    if (php_embed_init(0, NULL) == FAILURE) {
        fprintf(stderr, "php_embed_init failed\n");
        return 2;
    }
    if (!zend_hash_str_exists(&module_registry, "envelock", sizeof("envelock") - 1)) {
        fprintf(stderr, "the envelock extension is not loaded (PHPRC=%s)\n",
                getenv("PHPRC") ? getenv("PHPRC") : "");
        return 2;
    }
    /* The main thread's request (opened by php_embed_init) stays open; the workers run their own. */
    ids = calloc((size_t) threads, sizeof(*ids));
    for (i = 0; i < threads; i++) {
        if (pthread_create(&ids[i], NULL, worker, NULL) != 0) {
            fprintf(stderr, "pthread_create failed for thread %d\n", i);
            return 2;
        }
    }
    for (i = 0; i < threads; i++) {
        pthread_join(ids[i], NULL);
    }
    php_embed_shutdown();
    printf("threads=%d requests=%d ok=%ld bad=%ld start_failures=%ld\n", threads, requests,
           ok_count, bad_count, start_failures);
    return (ok_count == (long) threads * requests && bad_count == 0 && start_failures == 0) ? 0 : 1;
}
