# External audit 2026 — resolution of findings (ENV-2026-01..33)

**English** · [Español](es/AUDITORIA-EXTERNA-ENV2026.md) (translated from the Spanish original)

Second external audit pass on Envelock 1.0.0 (unreleased). This document records, per finding, the
defect, the fix applied and the regression test that guards it. Rule followed for each one: reproduce
in code → fix → a test that fails without the fix → document.

Maintainer's decision on bytecode (ENV-04): **ship it in production (option a)**, with the **Ed25519
signature (verify-before-decrypt) as the trust boundary** — the same stance as upstream OPcache. The
deserializer's bounds are defence in depth, not a guarantee of robustness against every
malformed-but-signed image (which only a trusted signer can produce, and that signer can already ship
malicious source code to their own deployment).

Suite status after the fixes: **Python 503 passed / 6 skipped**, **native (PHP 8.3) 983
passed / 9 skipped**, 0 failures.

## Encoder / CLI / recommender (O-A)

| ID | Severity | Defect | Fix | Test |
|----|-----------|---------|------------|------|
| ENV-11 | High | `recommend`/`preflight --strict` failed open (`exit 0`) with a non-existent `--source` or a single file | `compatibility_findings`/`recommend_options` require `--source` to be a directory | `test_recommend_and_preflight_fail_closed_on_bad_source` |
| ENV-12 | High | The recommender enabled `--bytecode` by default (incompatible with the previous standard loader) and `--sealed` together with an `--exclude` of `.php` | `--bytecode` left out of the default set until the emitter is integrated; `--sealed` off if `exclude` has `.php` | `test_recommend_options_is_conservative_and_matches_the_cms_matrix` |
| ENV-13 | High | Case-sensitive recommender patterns, multi-line `eval` not detected, shell metacharacters not escaped | `IGNORECASE` patterns, multi-line scan, `shlex.quote`+`glob.escape` | `test_recommend_robust_against_evasion_and_shell_metachars` |
| ENV-14 | **Critical** | `--obfuscate-methods` corrupted public methods of nested anonymous classes (Fatal error) | A stack of nested scopes (`$nestedRanges`/`$inNested`) that excludes the bodies of nested classes | `test_obfuscate_methods_isolates_nested_anonymous_class_scope` (negative test: 255≠109) |
| ENV-15 | High | `--obfuscate-properties` silently changed results (a nested `$this->x` rewritten with the outer map) | The same nested-scope isolation in the properties pass | `test_obfuscate_properties_isolates_nested_anonymous_class_scope` |
| ENV-16 | Medium | `--obfuscate-flatten` did not resolve `use function get_defined_vars as …` aliases → `$__envlk_st` leaked | `NameResolver` before the eligibility check; the resolved name is the one checked | `test_obfuscate_flatten_refuses_frame_function_reached_through_an_alias` |
| ENV-17 | Medium | `secret_write` changed the mode of pre-existing parent directories (0755→0700) | A pre-existing parent is not chmod-ed again; it only warns if group/others can access it | `test_secret_write_does_not_clamp_preexisting_parent` |
| ENV-18 | Medium | `--expires` depended on DST (`time.mktime`) | `calendar.timegm(strptime(...))` (stable UTC); `--days` bounded | `test_licence_expires_is_dst_free` |
| ENV-19 | Medium | `verify` did not detect an added symlink/FIFO; `inspect` did not support identity descriptors | `os.walk(followlinks=False)`+`lstat`; `inspect` shows only the public material of an identity | `test_verify_package_flags_added_symlink`, `test_inspect_identity_descriptor_shows_only_public` |
| ENV-20 | Low | `server-install` root only; `licence --force` with a non-atomic `unlink`; host_ipv4 with 127.0.1.1 | `--owner-user` for a rootless deployment; `write_public` (atomic tmp+os.replace); host_ipv4 unified in ENV-30 | `test_server_install_allows_rootless_for_current_user`, `test_write_public_replaces_atomically_and_keeps_old_on_failure` |
| ENV-26 | High | `--virtualize` injected private locals through extra arguments from the caller; lines collapsed | It emits `\array_slice(\func_get_args(), 0, N)` (N = declared arity) and keeps the line breaks | `test_virtualize_rewrite_trims_caller_args_and_preserves_lines` |
| ENV-29 | High | (1) `--vault-strings` left secrets in cleartext when it went past `GIVE_UP`, while reporting success; (2) `--obfuscate-flatten` corrupted functions with InlineHTML | (1) fail-closed (`ValueError`); (2) `EnvFlattenEligibility` rejects `Stmt\InlineHTML` | `test_vault_pathological_constant_context_file_fails_closed`, `test_obfuscate_flatten_refuses_a_function_with_inline_html` |
| ENV-33 | Low | `remove_developer` left orphaned `minimums`; `audit-native.sh` with partial coverage | The removed developer's minimums are purged; `audit-native.sh` covers every unit (see ENV-33sh) | `test_developer_remove_purges_that_developers_minimums` |

## Bytecode to production + hardened (O-B)

| ID | Severity | Defect | Fix | Test |
|----|-----------|---------|------------|------|
| ENV-02 | **Critical** | The `nm -D` gate was neutralised by `-fvisibility=hidden`; `ENVELOCK_BCPOC` in the environment compiled `bc_run` (RCE) into a server loader | Explicit configure flags: `--enable-envelock-bcemit` (packager, emit only) / `--enable-envelock-bcrun-unsafe` (test only). No environment variable. A `function_exists` smoke test in the build scripts; a defensive `unset` | `test_server_loader_exposes_no_bytecode_emit_or_run_surface` |
| ENV-03 | **Critical** | The bytecode layer uses per-process global state without TLS → a race on ZTS SAPIs | `#error` under `ZTS` in the shim (82/83/84/85); `config.m4` detects ZTS→source-only; Windows `ts` build source-only | `test_bytecode_layer_refuses_to_build_under_zts` |
| ENV-04 | **Critical** | The deserializer trusts the internal offsets; a malformed-but-signed image could dereference arbitrary pointers | Active fail-closed bounds in `UNSERIALIZE_PTR/STR`, a fail-closed interned branch, the mmap `free()` and the `envelock_alloc` overflow fixed (82/83/84/85). **Boundary = the signature** (option a). DoS residual documented | `test_bytecode_loader_requires_empty_interned_region` + round-trip |
| ENV-09 | Medium | The decrypted `work` buffer leaked without being cleared on the error path, and was not marked `MADV_DONTDUMP` on the success path | `OPENSSL_cleanse` on error + `envelock_bc_keep` (DONTDUMP) on success | bytecode package tests |

Emitter integration: an **emit-only** packager build (it exposes `envelock_bc_emit`, not `bc_run`). The
recommender offers `--bytecode` again for compatible projects (measured: it keeps docblocks, so
PrestaShop does not break); it supersedes `--sealed` (no source is shipped).

## C loader — security (O-C)

| ID | Severity | Defect | Fix | Test |
|----|-----------|---------|------------|------|
| ENV-05 | **Critical** | The O7 encrypted vault was exfiltrated through `array_map('__envelock_lit', …)` (it skipped C frames) | The direct caller frame is inspected; only user code (`ZEND_USER_CODE`) resolves a literal | `test_php_vault_lit_resolves_only_for_a_direct_call` |
| ENV-06 | **Critical** | A `--domain` licence could be bypassed with a forged `Host` header; broken IPv6 truncation | `SERVER_NAME` is used (not `HTTP_HOST`); bracketed IPv6 parsed in C and Python | `test_o8_domain_binding_follows_server_name_not_a_spoofed_host_header`, `test_domain_hash_parses_ipv6_brackets_and_strips_port` |
| ENV-07 | High | `__envelock_vm` allowed a DoS immune to `max_execution_time`, and `OP_CALL` bypassed the blocklist | An `EG(vm_interrupt)` check per instruction; blocklist+by-ref in `OP_CALL`; direct invocation only | `test_vm_runs_only_for_a_direct_call` |
| ENV-08 | High | `envelock_trusted_time` exposed as a userland function (DNS/TCP/TLS bypassing php.ini); it accepted `200` anywhere | Removed from `envelock_functions[]`; the status line is validated against `^HTTP/1.[01] <code>` | `test_o8_trusted_time_is_not_a_userland_function` |
| ENV-10 | Medium | Clock state opened without `O_NOFOLLOW`, mode 0644 | Both opens with `O_NOFOLLOW|O_CLOEXEC`, written 0600. (_Atomic/HMAC → residual) | clock suite |
| ENV-24 | **Critical** | `--vault-strings` corrupted `$_SESSION` with `\x00` by clearing a shared `zend_string` in place at RSHUTDOWN | The encrypted path returns an independent copy (`RETURN_STRINGL`) | — (covered by the vault/session regression) |
| ENV-25 | **Critical** | On a multi-developer host, B could sign A's manifest and delete security files | The manifest requires `signer_developer_index[s]==dev`; `lstat` (no symlink); paths with `..`/a leading separator/NUL/backslash refused | `test_php_enforce_manifest_rejects_another_developers_manifest` |
| ENV-28 | High | `--sealed` let cleartext PHP run **outside** the sealed root (LFI/`/tmp`); O3 did not cover `zend_execute_internal` | While `sealed_active`, any unprotected PHP is refused (except the allowlist); `zend_execute_internal` is checked in paranoid mode | `test_php_sealed_refuses_plain_php_outside_tree` + sealed suite |
| ENV-30 | Medium | `machine_fingerprint` diverged between C/Python (n==17, cap of 64 before sorting, tunnels); `licence_parse` failed open with unknown bits | Fingerprint unified through `/sys/class/net/<name>/device` (excludes veth/tun/tap/bridge); fail-closed on `fields & ~KNOWN` and on reserved bytes | `test_o8_machine_fingerprint_agrees…`, `test_o8_licence_with_an_unknown_field_bit_is_refused` |
| ENV-31 | Medium | `identity.bin`/`licence.bin` opened without `O_NOFOLLOW`; `atol(INI_STR(...))` with NULL → SIGSEGV | `O_NOFOLLOW` on the secret open; a NULL guard on the numeric `INI_STR` | — |
| ENV-32 | Medium | `trusted_time`: `strptime` dependent on `LC_TIME`; `timeout*1000` overflow; `Host` truncation | Field-by-field date parser (locale-independent); timeout clamp; `Host` truncation check | — |

Documented O-C residuals (low-impact defence in depth): HMAC of the clock record,
`argtypes`/`restype` in the Windows fingerprint (ctypes), re-applying `mlock` after `fork()`,
`dladdr` validation of `zend_compile_file` with `allow_opcache=1`.

## GUI (O-D)

| ID | Severity | Defect | Fix | Test |
|----|-----------|---------|------------|------|
| ENV-21 | Medium | `_run_pack` deleted the output folder before asking for passwords; inaccurate PHP8 help | Passwords are asked for before the output is touched; accurate help text | — |
| ENV-22 | Medium | `recommend` ran synchronously and froze Tk | It runs in a thread through `_run_async` | — |
| ENV-27 | High | `install_vc_redist`: TOCTOU in `%TEMP%`, weak X.509 validation, zip bomb in `_extract_zip` | Decompression bound; HANDLE with `FileShare.Read` during verify+UAC; `RevocationMode=Online` + a `Build()` check; PowerShell by absolute path | `test_extract_zip_refuses_a_zip_bomb`, `test_extract_zip_refuses_path_traversal` |

Residual: pinning the exact SHA-256 thumbprints of the Microsoft roots (not pinned without verified
values; an online `chain.Build` + an anchored `O=Microsoft Corporation` subject is the robust validation applied).

## Scripts / docs (O-E)

| ID | Severity | Defect | Fix | Test |
|----|-----------|---------|------------|------|
| ENV-01 | High | The ZIP left out `third_party/php-parser`; `check_release` reported success | `check_release.py --require-complete` checks the required input files | `test_require_complete_flags_an_incomplete_release` |
| ENV-23 | Low | Contradictions in the documentation (ASSISTANT O6, CHANGELOG ENV-AUD-01/16, third_party, ROADMAP O9) | Documentation updated in this pass; ENV-AUD-01 is closed by ENV-05 and ENV-AUD-16 by ENV-27 | — |
| ENV-33sh | Low | `audit-native.sh` analysed only 3 units, without the bytecode | It analyses every C unit + `opcache/php*` with `-DENVELOCK_HAVE_BYTECODE=1` | checked by hand |
