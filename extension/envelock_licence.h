#ifndef ENVELOCK_LICENCE_H
#define ENVELOCK_LICENCE_H

#include <stddef.h>
#include <stdint.h>

/* Objective O8: deployment licenses.
 *
 * A license is an Ed25519-signed binary issued by the vendor for one server. It only ever
 * CONSTRAINS: it can make the loader refuse files it would otherwise run, never the other way
 * round. It is a separate file from the identity bundle on purpose — the identity holds this
 * server's private keys and is generated on the server, while a license is a public document.
 *
 * Format 1 (big-endian), ENVELOCK_LICENCE_SIZE bytes; what the encoder still writes when none of
 * format 2's additions is used:
 *    0  magic "ENVLKLIC" (8) | format u8 = 1 | fields u8
 *   10  expires u64           Unix seconds, 0 = no expiry
 *   18  machine 32            SHA-256 host fingerprint, all-zero = unbound
 *   50  domain 32             SHA-256, all-zero = unbound
 *   82  ip 32                 SHA-256 of ALL the host's IPv4 addresses, all-zero = unbound
 *  114  zero padding to 176
 *  176  Ed25519 signature over bytes 0..176
 *
 * Format 2 (from the release after 1.2.0): several domains, the host's IP being ONE of a list
 * (IPv4 or IPv6), and a license that applies to one project only. Variable length:
 *    0  magic "ENVLKLIC" (8) | format u8 = 2 | fields u8
 *   10  expires u64
 *   18  machine 32
 *   50  project 16            the project UUID it applies to, all-zero = every project
 *   66  domain_count u8 | ip_count u8      each 0..ENVELOCK_LICENCE_V2_ENTRIES
 *   68  domain_count x 32     SHA-256 of each served name the license allows (any one matches)
 *   ..  ip_count x 32         SHA-256 of each address the license allows (any one of the host's)
 *   ..  Ed25519 signature (64) over everything before it
 * An older loader refuses a format 2 license (unknown format, fail closed).
 *
 * No JSON because this loader has no JSON parser. */
#define ENVELOCK_LICENCE_MAGIC "ENVLKLIC"
#define ENVELOCK_LICENCE_FORMAT 1U
#define ENVELOCK_LICENCE_FORMAT_V2 2U
#define ENVELOCK_LICENCE_SIZE 240U          /* format 1 */
#define ENVELOCK_LICENCE_BODY 176U          /* format 1: the signed part */
#define ENVELOCK_LICENCE_SIGNATURE 64U
#define ENVELOCK_LICENCE_V2_HEAD 68U
#define ENVELOCK_LICENCE_V2_ENTRIES 16U
#define ENVELOCK_LICENCE_MAX_SIZE \
    (ENVELOCK_LICENCE_V2_HEAD + 2U * ENVELOCK_LICENCE_V2_ENTRIES * 32U + ENVELOCK_LICENCE_SIGNATURE)
#define ENVELOCK_LICENCE_FIELD_EXPIRY 0x01U
#define ENVELOCK_LICENCE_FIELD_MACHINE 0x02U
#define ENVELOCK_LICENCE_FIELD_DOMAIN 0x04U
#define ENVELOCK_LICENCE_FIELD_IP 0x08U
#define ENVELOCK_LICENCE_FIELD_PROJECT 0x10U   /* format 2 only */
/* Every field bit this loader understands, per format. A licence that sets any other bit carries a
 * constraint a newer encoder added, which THIS loader cannot enforce: it must be REFUSED, not run
 * with the unknown constraint silently ignored (fail-open) (ENV-2026-30). */
#define ENVELOCK_LICENCE_KNOWN_FIELDS \
    (ENVELOCK_LICENCE_FIELD_EXPIRY | ENVELOCK_LICENCE_FIELD_MACHINE | \
     ENVELOCK_LICENCE_FIELD_DOMAIN | ENVELOCK_LICENCE_FIELD_IP)
#define ENVELOCK_LICENCE_KNOWN_FIELDS_V2 (ENVELOCK_LICENCE_KNOWN_FIELDS | ENVELOCK_LICENCE_FIELD_PROJECT)

typedef struct _envelock_licence {
    uint8_t format;
    uint8_t fields;
    uint64_t expires;                 /* 0 = never */
    unsigned char machine[32];        /* all-zero = unbound */
    unsigned char ip[32];             /* format 1: the host's whole IPv4 set */
    unsigned char project[16];        /* format 2: all-zero = every project */
    uint8_t domain_count;             /* format 1: 0 or 1 (its one domain is domains[0]) */
    uint8_t ip_count;                 /* format 2: per-address hashes in ips[] */
    unsigned char domains[ENVELOCK_LICENCE_V2_ENTRIES][32];
    unsigned char ips[ENVELOCK_LICENCE_V2_ENTRIES][32];
} envelock_licence;

/* Parses a license of either format. Returns 1 on a well-formed license this loader supports. */
int envelock_licence_parse(const unsigned char *blob, size_t length, envelock_licence *out);

/* Checks the Ed25519 signature (the last 64 bytes, over everything before them) against the
 * trusted developer keys. `signers` is signer_count x 32 raw public keys. Returns 1 if any of them
 * signed it. */
int envelock_licence_signed_by(const unsigned char *blob, size_t length,
                               const unsigned char (*signers)[32], int signer_count);

/* SHA-256 fingerprint of this host, matching encoder.machine_fingerprint() byte for byte:
 *  Linux:   SHA256("envelock-machine-1" + "\n" machine-id + "\n" each MAC of a device-backed NIC,
 *           lowercased, sorted);
 *  Windows: SHA256("envelock-machine-win-1" + "\n" MachineGuid + "\n" each MAC of a hardware
 *           interface, lowercased, sorted, once each);
 *  macOS:   SHA256("envelock-machine-mac-1" + "\n" the hardware UUID (IOPlatformUUID), lowercased).
 * Returns 1 and fills out[32], or 0 when the host reports nothing to bind to. */
int envelock_machine_fingerprint(unsigned char out[32]);

/* The host name this server serves, lowercased and without any port: the SAPI's SERVER_NAME of the
 * current request in a web SAPI (not the client's Host header, ENV-2026-06), otherwise the
 * machine's own host name (CLI/phpdbg/embed, whose $_SERVER comes from the environment, or a worker
 * before any request). buf must hold at least ENVELOCK_HOST_MAX. Returns the length, or 0 when
 * nothing is available.
 *
 * Honest limit: SERVER_NAME is what the web server is configured to serve, but Apache with
 * UseCanonicalName Off derives it from the client's Host header, and the server administrator
 * controls it either way. What this raises is the cost of moving a deployment to another server and
 * having it work by accident or by copying; it is not an access control. */
#define ENVELOCK_HOST_MAX 256U
size_t envelock_host_domain(char *buf, size_t cap);

/* Format 1: SHA-256 of this host's own IPv4 addresses (loopback excluded, sorted), matching
 * encoder.host_ips_hash(). Unlike the Host header these are not something a remote caller chooses.
 * Returns 1 and fills out[32], or 0 when the host has no non-loopback IPv4 address. */
int envelock_host_ips_hash(unsigned char out[32]);

/* Format 2: SHA-256("envelock-ip-2\n" + address) of each of this host's addresses -- IPv4 and IPv6,
 * loopback, link-local IPv6 and IPv4-mapped/compatible forms excluded, in the RFC 5952 text form --
 * matching encoder.ip_address_hash(). Fills up to `cap` entries and *count. Returns 1, or 0 when the
 * host has more than `cap` addresses or they cannot be listed. */
#define ENVELOCK_HOST_ADDRESSES_MAX 256U
int envelock_host_ip_hashes(unsigned char (*out)[32], size_t cap, size_t *count);

/* The reason this license must be refused right now (static, human-readable), or NULL when it is
 * acceptable. The caller has already verified the signature and the format, and -- for a license
 * bound to a project -- that the file belongs to it.
 *
 * `request_active` says whether there is an HTTP request to look at. It matters for the domain
 * binding and nothing else: at startup a worker has served nothing yet, so there is no Host header
 * and the only name available would be the machine's own — checking the domain there would refuse
 * every web deployment whose licensed name is not its host name. Expiry, machine and IP are
 * knowable at startup and are checked either way. */
const char *envelock_licence_refusal(const envelock_licence *licence, int request_active);

/* Called at the start of every request (RINIT): forgets the IP fingerprints cached for the previous
 * request (envelock_licence_refusal caches the host-bound checks; see envelock_licence.c). */
void envelock_licence_request_start(void);

/* Called when a thread's module globals are destroyed (GSHUTDOWN, per thread under ZTS): frees the
 * per-thread address list of the current thread. */
void envelock_licence_thread_end(void);

#endif /* ENVELOCK_LICENCE_H */
