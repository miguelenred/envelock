/*
  +----------------------------------------------------------------------+
  | Envelock — PHP source protection.                                    |
  | Apache License 2.0 (see LICENSE).                                    |
  +----------------------------------------------------------------------+
*/

/* ENVELOCK_HOSTID_STANDALONE: a test harness compiles the host-identity part of this file without
 * PHP, to compare the Windows and macOS fingerprints with the encoder's on a machine of that kind
 * (tests/test_licence_hostid.py). It supplies envelock_sha256 itself. */
#ifdef ENVELOCK_HOSTID_STANDALONE
# ifdef _WIN32
#  define PHP_WIN32 1
#  ifndef _WIN32_WINNT
#   define _WIN32_WINNT 0x0A00
#  endif
#  define WIN32_LEAN_AND_MEAN
#  include <winsock2.h>
#  include <windows.h>
# endif
# include <stddef.h>
int envelock_sha256(const unsigned char *data, size_t length, unsigned char out[32]);
#else
# ifdef HAVE_CONFIG_H
#  include "config.h"
# endif
# include "php.h"
# include "php_variables.h"          /* PG(http_globals): the request's $_SERVER */
# include "SAPI.h"
# include "envelock_crypto.h"
#endif
#include "envelock_licence.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
/* <unistd.h> is POSIX-only and not needed here outside the POSIX branch below (which includes it for
 * dirent/ifaddrs); including it unconditionally broke the Windows build. */

#ifdef PHP_WIN32
/* Host identity on Windows: the registry's MachineGuid, the MAC addresses of the hardware network
 * interfaces (GetIfTable2) and the unicast addresses (GetUnicastIpAddressTable), all from
 * iphlpapi, which every supported Windows has. */
# include <winsock2.h>
# include <ws2tcpip.h>
# include <iphlpapi.h>
# include <netioapi.h>
# ifdef _MSC_VER
#  pragma comment(lib, "iphlpapi.lib")
#  pragma comment(lib, "advapi32.lib")
# endif
# ifndef RRF_SUBKEY_WOW6464KEY
#  define RRF_SUBKEY_WOW6464KEY 0x00010000
# endif
#else
# include <dirent.h>
# include <unistd.h>
# include <ifaddrs.h>
# include <netinet/in.h>
# include <arpa/inet.h>
# include <sys/socket.h>
# include <sys/stat.h>      /* stat(): only count interfaces backed by a real device (ENV-2026-30) */
# include <net/if.h>
#endif

/* Fingerprint domain separators. Must match encoder.machine_fingerprint() byte for byte.
 * The label carries NO trailing newline: every part, including the machine-id that follows the
 * label, is preceded by the '\n' written before it. Getting this wrong is silent and total — the
 * two sides would compute different fingerprints and every machine-bound license would be refused,
 * so the pair is covered by a test that compares them on the same host. Each system has a label of
 * its own, so the same value read on two kinds of system can never give the same fingerprint. */
#define ENVELOCK_MACHINE_INFO "envelock-machine-1"
#define ENVELOCK_MACHINE_WIN_INFO "envelock-machine-win-1"
#define ENVELOCK_MACHINE_MAC_INFO "envelock-machine-mac-1"
#define ENVELOCK_MACHINE_MAX 4096U     /* machine-id + up to ~100 MACs; ample */
#define ENVELOCK_MAC_LEN 17U           /* "aa:bb:cc:dd:ee:ff" */
/* Domain and IP fingerprints carry their own labels, so a host whose name happens to equal its
 * machine-id cannot collide across the two constraints. Neither label ends in a newline: every
 * part is preceded by its separator (this is what the machine fingerprint got wrong once). */
#define ENVELOCK_DOMAIN_INFO "envelock-domain-1"
#define ENVELOCK_DOMAIN_INFO_LEN 17U
#define ENVELOCK_IP_INFO "envelock-ip-1"
#define ENVELOCK_IP_INFO_LEN 13U
#define ENVELOCK_IP2_INFO "envelock-ip-2"
#define ENVELOCK_IP2_INFO_LEN 13U
/* Most MACs / addresses a fingerprint takes. ALL entries are collected (and sorted, as the encoder
 * does); a host with more than this refuses binding rather than silently using the first ones in
 * enumeration order, which is not stable. */
#define ENVELOCK_MACS_MAX 256U
#define ENVELOCK_ADDR_TEXT 48U         /* the longest IPv6 text form is 39 bytes */

static int envelock_all_zero(const unsigned char *p, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++) {
        if (p[i] != 0) {
            return 0;
        }
    }
    return 1;
}

static uint64_t envelock_be64(const unsigned char *p)
{
    uint64_t v = 0;
    size_t i;
    for (i = 0; i < 8; i++) {
        v = (v << 8) | (uint64_t) p[i];
    }
    return v;
}

int envelock_licence_parse(const unsigned char *blob, size_t length, envelock_licence *out)
{
    size_t i;
    if (!blob || !out || length < ENVELOCK_LICENCE_V2_HEAD + ENVELOCK_LICENCE_SIGNATURE) {
        return 0;
    }
    memset(out, 0, sizeof(*out));
    if (memcmp(blob, ENVELOCK_LICENCE_MAGIC, 8) != 0) {
        return 0;
    }
    out->format = blob[8];
    out->fields = blob[9];
    out->expires = envelock_be64(blob + 10);
    memcpy(out->machine, blob + 18, 32);
    if (out->format == ENVELOCK_LICENCE_FORMAT) {
        if (length != ENVELOCK_LICENCE_SIZE) {
            return 0;
        }
        /* Fail closed on an unknown constraint bit: a future encoder may add a field this loader
         * cannot enforce, and running the package while ignoring it would be fail-open
         * (ENV-2026-30). */
        if ((out->fields & ~ENVELOCK_LICENCE_KNOWN_FIELDS) != 0) {
            return 0;
        }
        /* The reserved padding (bytes 114..175, before the signature) must be zero: a non-zero byte
         * there means a different layout than this loader knows, so refuse rather than verify a
         * blob it may be misreading (ENV-2026-30). */
        if (!envelock_all_zero(blob + 114, ENVELOCK_LICENCE_BODY - 114)) {
            return 0;
        }
        memcpy(out->domains[0], blob + 50, 32);
        memcpy(out->ip, blob + 82, 32);
        /* A constraint flagged absent but non-zero (or vice versa) means the file was edited by hand
         * or by a mismatched encoder. Refuse rather than guess which of the two to believe. */
        if (((out->fields & ENVELOCK_LICENCE_FIELD_DOMAIN) != 0) == envelock_all_zero(out->domains[0], 32)) {
            return 0;
        }
        if (((out->fields & ENVELOCK_LICENCE_FIELD_IP) != 0) == envelock_all_zero(out->ip, 32)) {
            return 0;
        }
        out->domain_count = (out->fields & ENVELOCK_LICENCE_FIELD_DOMAIN) ? 1 : 0;
    } else if (out->format == ENVELOCK_LICENCE_FORMAT_V2) {
        size_t domains = blob[66], ips = blob[67], at = ENVELOCK_LICENCE_V2_HEAD;
        if ((out->fields & ~ENVELOCK_LICENCE_KNOWN_FIELDS_V2) != 0) {
            return 0;
        }
        if (domains > ENVELOCK_LICENCE_V2_ENTRIES || ips > ENVELOCK_LICENCE_V2_ENTRIES ||
            length != ENVELOCK_LICENCE_V2_HEAD + 32U * (domains + ips) + ENVELOCK_LICENCE_SIGNATURE) {
            return 0;
        }
        memcpy(out->project, blob + 50, 16);
        out->domain_count = (uint8_t) domains;
        out->ip_count = (uint8_t) ips;
        for (i = 0; i < domains; i++, at += 32) {
            memcpy(out->domains[i], blob + at, 32);
            if (envelock_all_zero(out->domains[i], 32)) {
                return 0;                  /* an all-zero entry binds nothing: a damaged license */
            }
        }
        for (i = 0; i < ips; i++, at += 32) {
            memcpy(out->ips[i], blob + at, 32);
            if (envelock_all_zero(out->ips[i], 32)) {
                return 0;
            }
        }
        if (((out->fields & ENVELOCK_LICENCE_FIELD_DOMAIN) != 0) != (domains != 0)) {
            return 0;
        }
        if (((out->fields & ENVELOCK_LICENCE_FIELD_IP) != 0) != (ips != 0)) {
            return 0;
        }
        if (((out->fields & ENVELOCK_LICENCE_FIELD_PROJECT) != 0) == envelock_all_zero(out->project, 16)) {
            return 0;
        }
    } else {
        return 0;
    }
    if (((out->fields & ENVELOCK_LICENCE_FIELD_MACHINE) != 0) == envelock_all_zero(out->machine, 32)) {
        return 0;
    }
    if (((out->fields & ENVELOCK_LICENCE_FIELD_EXPIRY) != 0) != (out->expires != 0)) {
        return 0;
    }
    return 1;
}

#ifndef ENVELOCK_HOSTID_STANDALONE
int envelock_licence_signed_by(const unsigned char *blob, size_t length,
                               const unsigned char (*signers)[32], int signer_count)
{
    int s;
    if (!blob || !signers || length <= ENVELOCK_LICENCE_SIGNATURE) {
        return 0;
    }
    /* envelock_verify signs/verifies the package layout (header + body + trailing signature) and
     * takes the whole blob, so it is not usable for a license. Verify the raw Ed25519 signature
     * (the last 64 bytes) over everything before it. */
    for (s = 0; s < signer_count; s++) {
        if (envelock_verify_detached(blob, length - ENVELOCK_LICENCE_SIGNATURE,
                                     blob + length - ENVELOCK_LICENCE_SIGNATURE, signers[s]) == 1) {
            return 1;
        }
    }
    return 0;
}
#endif

/* Trim ASCII whitespace in place and return the length. */
static size_t envelock_trim(char *s)
{
    size_t end;
    size_t start = 0;
    while (s[start] == ' ' || s[start] == '\t' || s[start] == '\n' || s[start] == '\r') {
        start++;
    }
    if (start) {
        memmove(s, s + start, strlen(s + start) + 1);
    }
    end = strlen(s);
    while (end > 0 && (s[end - 1] == ' ' || s[end - 1] == '\t'
                       || s[end - 1] == '\n' || s[end - 1] == '\r')) {
        s[--end] = '\0';
    }
    return end;
}

static void envelock_ascii_lower(char *s, size_t len)
{
    size_t i;
    for (i = 0; i < len; i++) {
        if (s[i] >= 'A' && s[i] <= 'Z') {
            s[i] = (char) (s[i] - 'A' + 'a');
        }
    }
}

/* Insertion sort of fixed-width strings: the counts are tiny and this keeps the file free of a qsort
 * comparator. */
static void envelock_sort_strings(char *base, size_t count, size_t width)
{
    size_t i, j;
    char tmp[ENVELOCK_ADDR_TEXT];
    for (i = 1; i < count; i++) {
        for (j = i; j > 0 && strcmp(base + (j - 1) * width, base + j * width) > 0; j--) {
            memcpy(tmp, base + (j - 1) * width, width);
            memcpy(base + (j - 1) * width, base + j * width, width);
            memcpy(base + j * width, tmp, width);
        }
    }
}

/* label + ("\n" + lead) + ("\n" + part)... hashed (lead may be NULL); 0 when the buffer would not
 * hold it (refused, never truncated). */
static int envelock_hash_parts(const char *label, const char *lead, const char *parts, size_t count,
                               size_t width, unsigned char out[32])
{
    unsigned char buf[ENVELOCK_MACHINE_MAX];
    size_t used = strlen(label), i;
    memcpy(buf, label, used);
    for (i = 0; i < count + (lead != NULL); i++) {
        const char *part = (lead != NULL) ? (i == 0 ? lead : parts + (i - 1) * width) : parts + i * width;
        size_t len = strlen(part);
        if (used + len + 1 >= ENVELOCK_MACHINE_MAX) {
            return 0;
        }
        buf[used++] = '\n';
        memcpy(buf + used, part, len);
        used += len;
    }
    return envelock_sha256(buf, used, out);
}

/* "aa:bb:cc:dd:ee:ff" for a 6-byte hardware address, or 0 when it carries no identity. */
static int envelock_mac_text(const unsigned char *mac, char out[ENVELOCK_MAC_LEN + 1])
{
    static const unsigned char ones[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
    if (envelock_all_zero(mac, 6) || memcmp(mac, ones, 6) == 0) {
        return 0;
    }
    snprintf(out, ENVELOCK_MAC_LEN + 1, "%02x:%02x:%02x:%02x:%02x:%02x",
             mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    return 1;
}

/* An address in its canonical text form, the one Python's ipaddress module prints: dotted quad for
 * IPv4; for IPv6 (RFC 5952) lowercase hextets without leading zeros and the longest run of two or
 * more zero hextets (the first, on a tie) as "::". Written here rather than with inet_ntop, whose
 * output differs between systems for some IPv6 forms. Returns 0 for an address a license never binds:
 * unspecified, loopback, IPv6 link-local (fe80::/10, which every interface has and which only means
 * something together with its interface) and the IPv4-mapped/compatible forms (::/80 prefix). An
 * IPv4 address is always written (loopback is left out by the caller, as format 1 always did). */
static int envelock_ip_text(int is_v6, const unsigned char *a, char out[ENVELOCK_ADDR_TEXT])
{
    if (!is_v6) {
        snprintf(out, ENVELOCK_ADDR_TEXT, "%u.%u.%u.%u", a[0], a[1], a[2], a[3]);
        return 1;
    } else {
        unsigned int h[8];
        int i, best = -1, best_len = 0, run = -1, run_len = 0;
        size_t used = 0;
        if (envelock_all_zero(a, 10)) {
            return 0;                      /* ::, ::1, ::a.b.c.d and ::ffff:a.b.c.d */
        }
        if (a[0] == 0xfe && (a[1] & 0xc0) == 0x80) {
            return 0;                      /* fe80::/10 */
        }
        for (i = 0; i < 8; i++) {
            h[i] = ((unsigned int) a[2 * i] << 8) | a[2 * i + 1];
            if (h[i] == 0) {
                if (run < 0) {
                    run = i;
                    run_len = 0;
                }
                run_len++;
                if (run_len > best_len) {
                    best = run;
                    best_len = run_len;
                }
            } else {
                run = -1;
            }
        }
        if (best_len < 2) {
            best = -1;
        }
        out[0] = '\0';
        for (i = 0; i < 8; i++) {
            if (i == best) {
                used += (size_t) snprintf(out + used, ENVELOCK_ADDR_TEXT - used, "::");
                i += best_len - 1;
                continue;
            }
            used += (size_t) snprintf(out + used, ENVELOCK_ADDR_TEXT - used,
                                      (used == 0 || out[used - 1] == ':') ? "%x" : ":%x", h[i]);
        }
        return 1;
    }
}

/* Every address of this host a license may bind (see envelock_ip_text), as text, in enumeration
 * order. with_v6 = 0 keeps the IPv4 ones only (format 1). Returns 1 with *count set, or 0 when they
 * cannot be listed or there are more than `cap`. */
static int envelock_host_addresses(char (*out)[ENVELOCK_ADDR_TEXT], size_t cap, size_t *count,
                                   int with_v6)
{
    *count = 0;
#ifdef PHP_WIN32
    {
        PMIB_UNICASTIPADDRESS_TABLE table = NULL;
        ULONG i;
        if (GetUnicastIpAddressTable(AF_UNSPEC, &table) != NO_ERROR || table == NULL) {
            return 0;
        }
        for (i = 0; i < table->NumEntries; i++) {
            const SOCKADDR_INET *sa = &table->Table[i].Address;
            char text[ENVELOCK_ADDR_TEXT];
            int ok = 0;
            if (sa->si_family == AF_INET) {
                const unsigned char *v4 = (const unsigned char *) &sa->Ipv4.sin_addr;
                /* No loopback flag here as getifaddrs has: 127/8 is the loopback interface's. */
                ok = v4[0] != 127 && envelock_ip_text(0, v4, text);
            } else if (sa->si_family == AF_INET6 && with_v6) {
                ok = envelock_ip_text(1, (const unsigned char *) &sa->Ipv6.sin6_addr, text);
            }
            if (!ok) {
                continue;
            }
            if (*count == cap) {
                FreeMibTable(table);
                return 0;
            }
            memcpy(out[(*count)++], text, sizeof(text));
        }
        FreeMibTable(table);
        return 1;
    }
#else
    {
        struct ifaddrs *list, *ifa;
        if (getifaddrs(&list) != 0) {
            return 0;
        }
        for (ifa = list; ifa != NULL; ifa = ifa->ifa_next) {
            char text[ENVELOCK_ADDR_TEXT];
            int ok = 0;
            if (!ifa->ifa_addr || (ifa->ifa_flags & IFF_LOOPBACK)) {
                continue;
            }
            if (ifa->ifa_addr->sa_family == AF_INET) {
                const struct sockaddr_in *sin = (const struct sockaddr_in *) (const void *) ifa->ifa_addr;
                ok = envelock_ip_text(0, (const unsigned char *) &sin->sin_addr, text);
            } else if (ifa->ifa_addr->sa_family == AF_INET6 && with_v6) {
                const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *) (const void *) ifa->ifa_addr;
                ok = envelock_ip_text(1, (const unsigned char *) &sin6->sin6_addr, text);
            }
            if (!ok) {
                continue;
            }
            if (*count == cap) {           /* more than we can hold: refuse, never truncate */
                freeifaddrs(list);
                return 0;
            }
            memcpy(out[(*count)++], text, sizeof(text));
        }
        freeifaddrs(list);
        return 1;
    }
#endif
}

#if !defined(PHP_WIN32) && !defined(__APPLE__)
/* Reads a small text file into buf (NUL-terminated), returning its length or -1. */
static long envelock_read_small(const char *path, char *buf, size_t cap)
{
    FILE *f;
    size_t got;
    f = fopen(path, "rb");
    if (!f) {
        return -1;
    }
    got = fread(buf, 1, cap - 1, f);
    fclose(f);
    buf[got] = '\0';
    return (long) got;
}
#endif

int envelock_machine_fingerprint(unsigned char out[32])
{
    char parts[ENVELOCK_MACS_MAX + 1][ENVELOCK_ADDR_TEXT];   /* Windows: the GUID, then the MACs */
    size_t count = 0;
#if defined(PHP_WIN32)
    /* MachineGuid, written at installation (and by sysprep), plus the MACs of the HARDWARE network
     * interfaces: virtual switches, VPN and tunnel adapters, which come and go, are left out, as the
     * Linux recipe leaves out interfaces without a device. One entry per MAC: Windows lists the
     * same adapter again for each filter driver bound to it. */
    {
        char guid[128];
        DWORD size = (DWORD) sizeof(guid);
        if (RegGetValueA(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Cryptography", "MachineGuid",
                         RRF_RT_REG_SZ | RRF_SUBKEY_WOW6464KEY, NULL, guid, &size) == ERROR_SUCCESS) {
            size_t len;
            guid[sizeof(guid) - 1] = '\0';
            len = envelock_trim(guid);
            if (len > 0 && len < ENVELOCK_ADDR_TEXT) {
                envelock_ascii_lower(guid, len);
                memcpy(parts[count++], guid, len + 1);
            }
        }
    }
    {
        PMIB_IF_TABLE2 table = NULL;
        size_t first = count, k;
        ULONG i;
        if (GetIfTable2(&table) == NO_ERROR && table != NULL) {
            for (i = 0; i < table->NumEntries; i++) {
                const MIB_IF_ROW2 *row = &table->Table[i];
                char mac[ENVELOCK_MAC_LEN + 1];
                int seen = 0;
                if (!row->InterfaceAndOperStatusFlags.HardwareInterface || row->PhysicalAddressLength != 6 ||
                    !envelock_mac_text(row->PhysicalAddress, mac)) {
                    continue;
                }
                for (k = first; k < count; k++) {
                    if (strcmp(parts[k], mac) == 0) {
                        seen = 1;
                        break;
                    }
                }
                if (seen) {
                    continue;
                }
                if (count == ENVELOCK_MACS_MAX + 1) {
                    FreeMibTable(table);
                    return 0;
                }
                memcpy(parts[count++], mac, sizeof(mac));
            }
            FreeMibTable(table);
        }
        envelock_sort_strings(parts[first], count - first, ENVELOCK_ADDR_TEXT);
    }
    if (count == 0) {
        return 0;
    }
    return envelock_hash_parts(ENVELOCK_MACHINE_WIN_INFO, NULL, parts[0], count, ENVELOCK_ADDR_TEXT, out);
#elif defined(__APPLE__)
    /* The hardware UUID (IOPlatformUUID, "Hardware UUID" in System Information), which gethostuuid()
     * returns without IOKit. It belongs to the logic board, so it survives a reinstall. */
    {
        unsigned char id[16];
        struct timespec wait = {5, 0};
        if (gethostuuid(id, &wait) != 0 || envelock_all_zero(id, 16)) {
            return 0;
        }
        snprintf(parts[0], ENVELOCK_ADDR_TEXT,
                 "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
                 id[0], id[1], id[2], id[3], id[4], id[5], id[6], id[7], id[8], id[9], id[10], id[11],
                 id[12], id[13], id[14], id[15]);
        count = 1;
    }
    return envelock_hash_parts(ENVELOCK_MACHINE_MAC_INFO, NULL, parts[0], count, ENVELOCK_ADDR_TEXT, out);
#else
    {
        size_t i;
        DIR *dir;
        struct dirent *entry;
        char line[256];
        char id[256];
        int have_id = 0;

        /* First source that answers wins, in the same order as the encoder. The id is hashed whole
         * (up to 255 bytes, as read). */
        static const char *const ids[] = {"/etc/machine-id", "/var/lib/dbus/machine-id"};
        long got = -1;
        for (i = 0; i < sizeof(ids) / sizeof(ids[0]) && !have_id; i++) {
            got = envelock_read_small(ids[i], id, sizeof(id));
            if (got > 0 && envelock_trim(id) > 0) {
                have_id = 1;
            }
        }

        dir = opendir("/sys/class/net");
        if (dir) {
            while ((entry = readdir(dir)) != NULL) {
                char path[512];
                struct stat dev_st;
                if (entry->d_name[0] == '.' || strcmp(entry->d_name, "lo") == 0) {
                    continue;
                }
                /* Only interfaces backed by a real device: a physical or virtio NIC has
                 * /sys/class/net/<name>/device; veth/tun/tap/bridge/bond/tunnel interfaces do NOT.
                 * This both unifies the C and Python fingerprints (which diverged on tunnels and on
                 * the 64-entry cap applied before sorting) and stops a container's transient veth*
                 * interfaces from changing the machine fingerprint when it restarts (ENV-2026-30). */
                snprintf(path, sizeof(path), "/sys/class/net/%s/device", entry->d_name);
                if (stat(path, &dev_st) != 0) {
                    continue;
                }
                snprintf(path, sizeof(path), "/sys/class/net/%s/address", entry->d_name);
                got = envelock_read_small(path, line, sizeof(line));
                if (got <= 0) {
                    continue;
                }
                if (envelock_trim(line) != ENVELOCK_MAC_LEN) {
                    continue;
                }
                envelock_ascii_lower(line, ENVELOCK_MAC_LEN);    /* lowercase, as the encoder does */
                /* 00:00:00:00:00:00 and ff:ff:ff:ff:ff:ff carry no identity. */
                if (strcmp(line, "00:00:00:00:00:00") == 0
                        || strcmp(line, "ff:ff:ff:ff:ff:ff") == 0) {
                    continue;
                }
                if (count == ENVELOCK_MACS_MAX) {    /* more than we can sort: refuse, never truncate */
                    closedir(dir);
                    return 0;
                }
                memcpy(parts[count], line, ENVELOCK_MAC_LEN);
                parts[count][ENVELOCK_MAC_LEN] = '\0';
                count++;
            }
            closedir(dir);
        }
        /* Sort, so interface enumeration order cannot change the fingerprint. */
        envelock_sort_strings(parts[0], count, ENVELOCK_ADDR_TEXT);
        /* Only the machine-id, with no usable MAC, still identifies the host (a container with a
         * stable machine-id). With neither, there is nothing to bind to. */
        if (!have_id && count == 0) {
            return 0;
        }
        return envelock_hash_parts(ENVELOCK_MACHINE_INFO, have_id ? id : NULL, parts[0], count,
                                   ENVELOCK_ADDR_TEXT, out);
    }
#endif
}

#ifndef ENVELOCK_HOSTID_STANDALONE
/* One $_SERVER entry as a NUL-terminated copy, or 0 if absent/not a string. */
static size_t envelock_server_entry(char *buf, size_t cap, const char *name)
{
    zval *server, *value;
    size_t len;
    if (cap == 0) {
        return 0;
    }
    /* $_SERVER is a LAZY auto-global: it is not materialised until userland touches it, and a
     * protected file's compile hook usually runs before anything does. Reading http_globals
     * without asking for it first finds an empty slot and silently falls back to the machine's own
     * name, which would make every domain-bound license fail on a web server. Measured: without
     * this call the entry is not an array even in the middle of a request that has a Host header. */
    zend_is_auto_global_str(ZEND_STRL("_SERVER"));
    server = &PG(http_globals)[TRACK_VARS_SERVER];
    if (Z_TYPE_P(server) != IS_ARRAY) {
        return 0;                       /* CLI, or a worker that has no request yet */
    }
    value = zend_hash_str_find(Z_ARRVAL_P(server), name, strlen(name));
    if (!value || Z_TYPE_P(value) != IS_STRING || Z_STRLEN_P(value) <= 0) {
        return 0;
    }
    len = (size_t) Z_STRLEN_P(value);
    if (len >= cap) {
        len = cap - 1;
    }
    memcpy(buf, Z_STRVAL_P(value), len);
    buf[len] = '\0';
    return envelock_trim(buf);
}
#endif

/* The machine's own host name: gethostname(), or on Windows the DNS host name
 * (GetComputerNameEx(ComputerNamePhysicalDnsHostname), which is what Python's socket.gethostname()
 * returns there and needs no Winsock start-up). */
static size_t envelock_machine_host_name(char *buf, size_t cap)
{
#ifdef PHP_WIN32
    DWORD size = (DWORD) cap;
    if (!GetComputerNameExA(ComputerNamePhysicalDnsHostname, buf, &size) || size == 0 || size >= cap) {
        buf[0] = '\0';
        return 0;
    }
    buf[size] = '\0';
    return strlen(buf);
#else
    if (gethostname(buf, cap - 1) != 0) {
        buf[0] = '\0';
        return 0;
    }
    buf[cap - 1] = '\0';
    return strlen(buf);
#endif
}

size_t envelock_host_domain(char *buf, size_t cap)
{
    size_t len = 0;
    char *colon;
    if (!buf || cap == 0) {
        return 0;
    }
    buf[0] = '\0';
#ifndef ENVELOCK_HOSTID_STANDALONE
    /* SERVER_NAME, NOT HTTP_HOST (ENV-2026-06): HTTP_HOST is the client's Host header, which any
     * client or reverse-proxy admin can set to the licensed domain to run the package on an
     * unauthorised server. SERVER_NAME is configured by the server (nginx server_name / Apache
     * ServerName / IIS binding / the CLI server), so it reflects the host the deployment actually
     * serves. A domain-bound licence is a NON-cryptographic control (see the encoder's --domain
     * warning); this just stops the trivial header-spoofing bypass.
     * Command-line SAPIs have no configured server name, and their $_SERVER is built from the
     * ENVIRONMENT, so `SERVER_NAME=licensed.example php app.php` would pass anywhere: there only the
     * machine's own host name counts. (Apache with UseCanonicalName Off also fills SERVER_NAME from
     * the client's Host header; that is documented, the server must set UseCanonicalName On.)
     * php-cgi is the exception this cannot tell apart: run by hand it is still the "cgi-fcgi" SAPI
     * and builds $_SERVER from the environment, exactly as CGI does from a web server, so there
     * SERVER_NAME comes from whoever started it -- like the web server configuration it stands for,
     * that is the server administrator, whom a domain binding does not stop (audit 2026-11-17). */
    if (!sapi_module.name || (strcmp(sapi_module.name, "cli") != 0
                              && strcmp(sapi_module.name, "phpdbg") != 0
                              && strcmp(sapi_module.name, "embed") != 0)) {
        len = envelock_server_entry(buf, cap, "SERVER_NAME");
    }
#endif
    if (len == 0) {
        len = envelock_machine_host_name(buf, cap);
        if (len == 0) {
            return 0;
        }
    }
    /* Strip the port. A bracketed IPv6 literal ("[...]:port" or "[...]") keeps what is inside the
     * brackets. The old code cut at the first ':', turning a bracketed IPv6 literal into "[" (the
     * address lost) (ENV-2026-06). Otherwise a "host:port" / "dotted-quad:port" form: cut at the
     * first colon. */
    if (buf[0] == '[') {
        char *close = strchr(buf, ']');
        if (close) {
            size_t inner = (size_t) (close - (buf + 1));
            memmove(buf, buf + 1, inner);
            buf[inner] = '\0';
            len = inner;
        }
    } else {
        colon = strchr(buf, ':');
        if (colon) {
            *colon = '\0';
            len = strlen(buf);
        }
    }
    envelock_ascii_lower(buf, len);
    return len;
}

int envelock_host_ips_hash(unsigned char out[32])
{
    /* Sorted dotted-quad IPv4s of the non-loopback interfaces. Same recipe as the encoder, and the
     * same reason for sorting: enumeration order is not stable. */
    char (*list)[ENVELOCK_ADDR_TEXT] = malloc(ENVELOCK_MACS_MAX * ENVELOCK_ADDR_TEXT);
    size_t count = 0;
    int ok;
    if (list == NULL) {
        return 0;
    }
    ok = envelock_host_addresses(list, ENVELOCK_MACS_MAX, &count, 0) && count > 0;
    if (ok) {
        envelock_sort_strings(list[0], count, ENVELOCK_ADDR_TEXT);
        ok = envelock_hash_parts(ENVELOCK_IP_INFO, NULL, list[0], count, ENVELOCK_ADDR_TEXT, out);
    }
    free(list);
    return ok;
}

int envelock_host_ip_hashes(unsigned char (*out)[32], size_t cap, size_t *count)
{
    char (*list)[ENVELOCK_ADDR_TEXT];
    size_t found = 0, i;
    int ok;
    *count = 0;
    if (cap > ENVELOCK_HOST_ADDRESSES_MAX) {
        cap = ENVELOCK_HOST_ADDRESSES_MAX;
    }
    list = malloc(cap * ENVELOCK_ADDR_TEXT);
    if (list == NULL) {
        return 0;
    }
    ok = envelock_host_addresses(list, cap, &found, 1);
    for (i = 0; ok && i < found; i++) {
        unsigned char buf[ENVELOCK_IP2_INFO_LEN + 1 + ENVELOCK_ADDR_TEXT];
        size_t len = strlen(list[i]);
        memcpy(buf, ENVELOCK_IP2_INFO, ENVELOCK_IP2_INFO_LEN);
        buf[ENVELOCK_IP2_INFO_LEN] = '\n';
        memcpy(buf + ENVELOCK_IP2_INFO_LEN + 1, list[i], len);
        ok = envelock_sha256(buf, ENVELOCK_IP2_INFO_LEN + 1 + len, out[i]);
    }
    free(list);
    if (ok) {
        *count = found;
    }
    return ok;
}

#ifndef ENVELOCK_HOSTID_STANDALONE
/* SHA-256("envelock-domain-1" + "\n" + name). Matches encoder.domain_hash(). */
static int envelock_domain_hash(const char *name, size_t len, unsigned char out[32])
{
    unsigned char buf[ENVELOCK_HOST_MAX + 32];
    if (!name || len == 0 || len > ENVELOCK_HOST_MAX) {
        return 0;
    }
    memcpy(buf, ENVELOCK_DOMAIN_INFO, ENVELOCK_DOMAIN_INFO_LEN);
    buf[ENVELOCK_DOMAIN_INFO_LEN] = '\n';
    memcpy(buf + ENVELOCK_DOMAIN_INFO_LEN + 1, name, len);
    return envelock_sha256(buf, ENVELOCK_DOMAIN_INFO_LEN + 1 + len, out);
}

/* The host-bound checks are cached, because they ran for EVERY protected file and they are the
 * expensive part: the IP binding is a getifaddrs() netlink dump, the machine binding reads
 * /etc/machine-id and every interface under /sys/class/net, about twenty system calls per file, then
 * SHA-256 (audit 2026-11-17).
 *  - The machine fingerprint once per process (per thread in ZTS) once it has been computed: only the
 *    machine's administrator can change its inputs, and it is first computed at start-up -- in the
 *    FPM master, before a pool's chroot -- so a chrooted worker, which has no /sys or
 *    /etc/machine-id, no longer refuses every file of a machine-bound package. A failed computation
 *    is not cached (it is retried).
 *  - The IP fingerprints once per request: addresses can change (DHCP) during a worker's life.
 * Expiry and the domain are still checked for every file (they are cheap, and the clock moves). */
ZEND_TLS int envelock_machine_known = 0;           /* ZEND_TLS is already `static` (thread-local in ZTS) */
ZEND_TLS unsigned char envelock_machine_here[32];
ZEND_TLS int envelock_ip_state = 0;                /* 0 = not computed this request, 1 = ok, -1 = none */
ZEND_TLS unsigned char envelock_ip_here[32];
ZEND_TLS int envelock_ip2_state = 0;               /* the same, for the per-address list */
ZEND_TLS size_t envelock_ip2_count = 0;
/* On the heap (8 KB, allocated once per thread), not in TLS: in a thread-safe PHP the module's whole
 * TLS block lives in glibc's small static TLS area -- PHP's own TSRM cache is initial-exec -- and an
 * 8 KB array there made dlopen fail ("cannot allocate memory in static TLS block", CI 2026-12-01). */
ZEND_TLS unsigned char (*envelock_ip2_here)[32] = NULL;

void envelock_licence_request_start(void)
{
    envelock_ip_state = 0;
    envelock_ip2_state = 0;
}

void envelock_licence_thread_end(void)
{
    free(envelock_ip2_here);           /* NULL when this thread never listed its addresses */
    envelock_ip2_here = NULL;
    envelock_ip2_state = 0;
}

static int envelock_machine_cached(unsigned char out[32])
{
    if (!envelock_machine_known) {
        if (envelock_machine_fingerprint(envelock_machine_here) != 1) {
            return 0;
        }
        envelock_machine_known = 1;
    }
    memcpy(out, envelock_machine_here, 32);
    return 1;
}

static int envelock_ips_cached(unsigned char out[32], int request_active)
{
    if (!request_active) {
        return envelock_host_ips_hash(out);          /* start-up: not a request, nothing to cache */
    }
    if (envelock_ip_state == 0) {
        envelock_ip_state = envelock_host_ips_hash(envelock_ip_here) == 1 ? 1 : -1;
    }
    if (envelock_ip_state != 1) {
        return 0;
    }
    memcpy(out, envelock_ip_here, 32);
    return 1;
}

/* Format 2: 1 when one of this host's addresses is in the license's list, 0 when none is, -1 when
 * the host's addresses cannot be listed (or it has none). */
static int envelock_ip_listed(const envelock_licence *licence, int request_active)
{
    size_t i, j;
    if (envelock_ip2_here == NULL) {
        envelock_ip2_here = malloc((size_t) ENVELOCK_HOST_ADDRESSES_MAX * 32U);
        if (envelock_ip2_here == NULL) {
            return -1;
        }
    }
    if (!request_active || envelock_ip2_state == 0) {
        envelock_ip2_state = envelock_host_ip_hashes(envelock_ip2_here, ENVELOCK_HOST_ADDRESSES_MAX,
                                                     &envelock_ip2_count) == 1 && envelock_ip2_count > 0
                             ? 1 : -1;
        if (!request_active) {
            int state = envelock_ip2_state;
            envelock_ip2_state = 0;        /* start-up: not a request, nothing to cache */
            if (state != 1) {
                return -1;
            }
            for (i = 0; i < envelock_ip2_count; i++) {
                for (j = 0; j < licence->ip_count; j++) {
                    if (memcmp(envelock_ip2_here[i], licence->ips[j], 32) == 0) {
                        return 1;
                    }
                }
            }
            return 0;
        }
    }
    if (envelock_ip2_state != 1) {
        return -1;
    }
    for (i = 0; i < envelock_ip2_count; i++) {
        for (j = 0; j < licence->ip_count; j++) {
            if (memcmp(envelock_ip2_here[i], licence->ips[j], 32) == 0) {
                return 1;
            }
        }
    }
    return 0;
}

const char *envelock_licence_refusal(const envelock_licence *licence, int request_active)
{
    if (!licence) {
        return "no license loaded";
    }
    if (licence->fields & ENVELOCK_LICENCE_FIELD_EXPIRY) {
        time_t now = time(NULL);
        /* The clock is not trustworthy (that is objective O8's anti-rollback item, still open), so
         * this compares against the local clock and says so in the message rather than pretending
         * to a guarantee it cannot give. */
        /* A clock at or before the epoch (0, or -1 on error) is no evidence of time at all: an
         * LD_PRELOAD shim freezing time() at 0 must not pass every expiry. */
        if (now <= 0) {
            return "the system clock reports no valid time, and the license has an expiry date";
        }
        if ((uint64_t) now >= licence->expires) {
            return "the license has expired";
        }
    }
    /* Only with a request in flight: before the first one there is no Host to compare, and the
     * fallback name would be the machine's own, which is a different thing than the site's. */
    if (request_active && (licence->fields & ENVELOCK_LICENCE_FIELD_DOMAIN)) {
        char here[ENVELOCK_HOST_MAX];
        unsigned char digest[32];
        size_t len = envelock_host_domain(here, sizeof(here)), i;
        int listed = 0;
        if (len == 0) {
            return "this server reports no host name, and the license is bound to a domain";
        }
        if (envelock_domain_hash(here, len, digest) != 1) {
            return "the license is bound to a different domain";
        }
        for (i = 0; i < licence->domain_count; i++) {
            if (memcmp(digest, licence->domains[i], 32) == 0) {
                listed = 1;
                break;
            }
        }
        if (!listed) {
            return "the license is bound to a different domain";
        }
    }
    if (licence->fields & ENVELOCK_LICENCE_FIELD_IP) {
        if (licence->format == ENVELOCK_LICENCE_FORMAT) {
            unsigned char here[32];
            if (envelock_ips_cached(here, request_active) != 1) {
                return "this server reports no IP address, and the license is bound to one";
            }
            if (memcmp(here, licence->ip, 32) != 0) {
                return "the license is bound to a different IP address";
            }
        } else {
            int listed = envelock_ip_listed(licence, request_active);
            if (listed < 0) {
                return "this server reports no IP address, and the license is bound to one";
            }
            if (listed == 0) {
                return "the license is bound to different IP addresses";
            }
        }
    }
    if (licence->fields & ENVELOCK_LICENCE_FIELD_MACHINE) {
        unsigned char here[32];
        if (envelock_machine_cached(here) != 1) {
            return "this host reports no machine identity, and the license is bound to one";
        }
        if (memcmp(here, licence->machine, 32) != 0) {
            return "the license is bound to a different machine";
        }
    }
    return NULL;
}
#endif /* !ENVELOCK_HOSTID_STANDALONE */
