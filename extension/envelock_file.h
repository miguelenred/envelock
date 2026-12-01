#ifndef ENVELOCK_FILE_H
#define ENVELOCK_FILE_H

#include <stdio.h>

/* Checks that an already-open identity file (it holds private keys) is protected from other
 * local users. Returns NULL if acceptable, otherwise a static, human-readable reason.
 * POSIX: regular file, no group/other permission bits, owned by the process user or by root
 * (objective O5: root ownership is what lets a PHP-FPM master read the keys at startup while the
 * pool users it forks cannot read them at all).
 * Windows (allow-list): regular file owned by, and with access entries only for, the account
 * the process runs as, SYSTEM, Administrators or OWNER RIGHTS; any other entry is refused. */
const char *envelock_identity_file_check(FILE *file);

/* Opens the identity file for reading without blocking on a FIFO or device (POSIX:
 * O_NONBLOCK, then the checks above reject anything that is not a regular file).
 * Windows: rejects UNC/device paths, because the identity holds private keys and must be a
 * local, ACL-controlled file (anti-SMB-theft). */
FILE *envelock_identity_open(const char *path);

/* envelock.identity_follow_symlinks: open the file a symlinked path resolves to (a Kubernetes secret
 * is "name -> ..data/name", ..data a symlink to the current version's folder), with no symlink left
 * to follow after resolving. Its check additionally requires the file to be owned by root: whoever
 * can plant a symlink somewhere on the path cannot make a root-owned 0400/0600 file, so following
 * links gives them nothing. Windows: the same as envelock_identity_open and its check. */
FILE *envelock_identity_open_resolved(const char *path);
const char *envelock_identity_file_check_resolved(FILE *file);

/* Opens a non-secret, signature-verified file (e.g. the runtime manifest) for reading. Unlike
 * envelock_identity_open it accepts UNC and extended-length paths on Windows: a protected app may
 * legitimately be hosted on a share, and the manifest's integrity comes from its Ed25519 signature
 * and release binding, not from local file permissions (ENV-AUD-18). */
FILE *envelock_plain_open(const char *path);

/* 1 iff the open FILE is a regular on-disk file (not a FIFO, device or directory). Used before
 * reading a public package file (the runtime manifest) opened with envelock_identity_open. */
int envelock_file_is_regular(FILE *file);

/* Size in bytes of the open FILE, or -1 when it cannot be read. */
long long envelock_file_size(FILE *file);

#ifdef _WIN32
#include <wchar.h>
/* Windows: converts a path setting to UTF-16 for the wide file APIs. A php.ini value is UTF-8, a
 * php.exe -d value is in the ANSI code page: valid UTF-8 is taken as UTF-8, anything else as ANSI.
 * Returns a malloc'd string (free() it) or NULL. */
wchar_t *envelock_path_wide(const char *path);

/* Windows, envelock.harden_memory: replace the access list of this process / of the calling thread
 * with one that denies memory reads, debugging, code injection and handle duplication to every
 * account but SYSTEM (and SeDebugPrivilege). Best effort; 1 when the list was set. */
int envelock_restrict_process_access(void);
int envelock_restrict_thread_access(void);
#endif

#endif
