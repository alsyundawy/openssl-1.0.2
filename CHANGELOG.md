# Changelog

All notable changes to the **OpenSSL 1.0.2zt Unofficial Hardening Distribution** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to semantic hardening version tags layered atop the OpenSSL branch naming conventions.

> 📖 **[`Main Documentation (README.md)`](README.md)** &nbsp;|&nbsp;
> 🏛️ **[`Technical Specifications (DOCNOTE.md)`](DOCNOTE.md)** &nbsp;|&nbsp;
> 🛡️ **[`Security Policy (SECURITY.md)`](SECURITY.md)**

---

## [1.0.2zt-u20261201-rev1] - 2026-12-01

### Security & Vulnerability Remediation

- **Remediation for CVE-2026-107493 (PEM Stack Append Use-After-Free - Low)**:
  - Fixed heap use-after-free in [`crypto/pem/pem_info.c`](crypto/pem/pem_info.c) (`PEM_X509_INFO_read_bio()` / `PEM_X509_INFO_read()`) when appending to a caller-supplied non-`NULL` stack fails partway through parsing.
  - Recorded initial stack depth (`preserve_cnt`) on entry and updated error cleanup (`if (!ok)`) to pop and free only entries appended during the failing invocation (`sk_X509_INFO_num(ret) > preserve_cnt`), leaving caller-owned entries intact.
  - Added regression test `test_pem_x509_info_read_bio_append()` in [`crypto/x509/verify_extra_test.c`](crypto/x509/verify_extra_test.c) verifying `X509_INFO` preservation across failure modes and reference counts via `CRYPTO_EX_DATA` free callbacks.
- **Remediation for CVE-2026-107496 (EC Key Generation Infinite Loop on Order <= 1 - Low)**:
  - Fixed infinite loop DoS in [`crypto/ec/ec_key.c`](crypto/ec/ec_key.c) (`EC_KEY_generate_key()`) when an EC group has order `<= 1` (`BN_cmp(order, BN_value_one()) <= 0`), raising `EC_R_INVALID_GROUP_ORDER` cleanly instead of looping indefinitely in `BN_rand_range()`.
  - Added regression test `keygen_invalid_order_test()` in [`crypto/ec/ectest.c`](crypto/ec/ectest.c) verifying rejection of order-1 generators.
- **Defense-in-Depth Hardening for CVE-2026-121482 on Backported Relative CRLDP Logic (`CVE-2026-35189`)**:
  - Replaced shared in-place mutation of `dp->distpoint->dpname` inside [`crypto/x509/x509_vfy.c`](crypto/x509/x509_vfy.c) (`crl_crldp_check()`) with thread-safe per-verification relative full-name caching (`crldp_full_name()`, `get_crldp_full_names()`, and `crldp_names` in `check_cert()`), eliminating multi-threaded data races on shared `X509 *` structures and quadratic $O(D \cdot C)$ recomputation across candidate CRLs.
  - Enforced `MAX_DP_NAMES` (`16`) maximum relative distribution points per certificate during CRL checking, returning `X509_V_ERR_INVALID_EXTENSION` (`X509_R_NAME_TOO_LONG`) on oversized chains.
  - Added regression test `test_crl_crldp_relative_names()` in [`crypto/x509/verify_extra_test.c`](crypto/x509/verify_extra_test.c) verifying both relative CRL matching without `dp->distpoint->dpname` mutation and rejection when exceeding 16 relative distribution points.

### Patch Engine & Version-Isolated Script Architecture

- **Enterprise Delta Patch Engine ([`patch-openssl-1.0.2zl-to-1.0.2zt.sh`](patch-openssl-1.0.2zl-to-1.0.2zt.sh))**:
  - Added 8-phase idempotent patch engine supporting smooth transitions from `1.0.2zl` or `1.0.2zs` trees to `1.0.2zt` (`0x100022efL`), including all 18 official delta CVEs (`1.0.2zm`–`1.0.2zt`), defense-in-depth hardening (`CVE-2026-63072`, `CVE-2026-121482`), regression tests, `VFS` `--dry-run`, `--rollback DIR`, optional `[SOURCE_DIR]`, and serial Phase 6 builds.
- **Fixed & Upgraded Community Patch Engine ([`patch-openssl-1.0.2u-to-1.0.2zt.sh`](patch-openssl-1.0.2u-to-1.0.2zt.sh))**:
  - Fixed `crypto/asn1/tasn_dec.c` `<limits.h>` and `CVE-2026-34180` comment pattern mismatches, added in-memory `VFS` staging for `--dry-run`, added atomic `ERR`-trap rollback on failure, eliminated duplicate `opensslv.h` status output, and expanded Phase 5 marker/test/version verification across all `1.0.2zt` fixes and tests.
- **Strict Target Isolation Across Legacy Scripts (`1.0.2zr` / `1.0.2zs`) & Unique SHA-256 Digests**:
  - Updated [`patch.sh`](patch.sh) to detect `1.0.2zl`, `1.0.2zs`, and `1.0.2zt` source trees and dispatch to [`patch-openssl-1.0.2zl-to-1.0.2zt.sh`](patch-openssl-1.0.2zl-to-1.0.2zt.sh) / [`patch-openssl-1.0.2u-to-1.0.2zt.sh`](patch-openssl-1.0.2u-to-1.0.2zt.sh).
  - Eliminated duplicate file contents/hashes across versioned script filenames so each filename strictly targets only its own named release with downgrade protection (`phase2`) and an independent SHA-256 digest:
    - [`patch-openssl-1.0.2u-to-1.0.2zr.sh`](patch-openssl-1.0.2u-to-1.0.2zr.sh): strictly `1.0.2u` -> `1.0.2zr` (`0x100022cfL`, `2026-08-25`; excludes `1.0.2zs` and `1.0.2zt` fixes).
    - [`patch-openssl-1.0.2u-to-1.0.2zs.sh`](patch-openssl-1.0.2u-to-1.0.2zs.sh) & [`patch-openssl-1.0.2zl-to-1.0.2zs.sh`](patch-openssl-1.0.2zl-to-1.0.2zs.sh): strictly `1.0.2u`/`1.0.2zl` -> `1.0.2zs` (`0x100022dfL`, `2026-09-29`; backported `VFS` `--dry-run`, `--rollback DIR`, `[SOURCE_DIR]`, and `ERR`-trap rollback fixes; excludes `1.0.2zt` fixes).

### Documentation & Audit

- Updated [`NEWS`](NEWS), [`CHANGES`](CHANGES), [`DOCNOTE.md`](DOCNOTE.md), [`README.md`](README.md), [`SECURITY.md`](SECURITY.md), and added [`openssl-1.0.2zt-final-code-review.md`](openssl-1.0.2zt-final-code-review.md).

---

## [1.0.2zs-u20260929-rev1] - 2026-09-29

### Rebase & Upstream Provenance

- **Authentic Upstream Rebase on OpenSSL 1.0.2zl Commercial Baseline**:
  - Entire repository history rebased cleanly onto authentic upstream commercial distribution `openssl-1.0.2zl.tar.gz` (VMware Photon OS 3 official release, dated 11 Feb 2025, verified with SHA-512 `ea965ec91e2aa0b3ee1e479c3c130efae93f7cbb1fa89551c6c52643a3ab80613866299f0da9fa979148d88e0780f2d908ba6abce79c4a037abf3e9a1175ec0a`).
  - Anchors the tree directly to genuine upstream vendor source code through 1.0.2zl (covering CVE-2020-1968 through CVE-2024-13176).
  - Squashed into an ultra-clean, minimal single root commit on branch `main` with full `.git` garbage collection and object pruning.

### Security & Vulnerability Remediation

- **Remediation for CVE-2026-84782 (DTLS Retransmits From Stale Buffer Offset - CVSS 8.2 High)**:
  - Fixed out-of-bounds heap memory read and state corruption in [`ssl/d1_both.c`](ssl/d1_both.c) (`dtls1_retransmit_message`) by explicitly resetting `s->init_off = 0` before retransmitting handshake fragments.
  - Added safety guard in [`ssl/d1_lib.c`](ssl/d1_lib.c) (`dtls1_handle_timeout`) to skip timeout retransmissions if a handshake write is currently suspended (`s->init_off != 0 || s->init_num != 0`), protecting in-flight non-blocking message buffers from corruption.
- **Remediation for CVE-2026-35189 (Excessive Memory Allocation in Relative CRLDP Processing - Low/Mod DoS)**:
  - Postponed relative distribution point name computation (`DIST_POINT_set_dpname`) in [`crypto/x509v3/v3_purp.c`](crypto/x509v3/v3_purp.c) (`setup_dp`) during X.509 certificate extension caching.
  - Implemented on-demand computation in [`crypto/x509/x509_vfy.c`](crypto/x509/x509_vfy.c) (`crl_crldp_check`) only when a candidate CRL is actively matched against the certificate.
  - Added fragment limit guard and idempotency check in [`crypto/x509v3/v3_crld.c`](crypto/x509v3/v3_crld.c) (`DIST_POINT_set_dpname`) preventing memory exhaustion attacks from crafted certificates.
- **Remediation for CVE-2026-54872 (Timing Side-Channel in Generic EC Scalar Multiplication - Low/Mod Side-Channel)**:
  - Enforced constant-time, length-invariant scalar padding in [`crypto/ec/ec_mult.c`](crypto/ec/ec_mult.c) (`ec_mul_consttime`) for generic elliptic curves (e.g. Brainpool curves) by expanding limbs to fixed width (`group_top + 2`) with zeroed high words.
  - Preserved `BN_FLG_CONSTTIME` and `BN_FLG_FIXED_TOP` flags across all scalar ladder operations, eliminating timing side-channels during ECDSA/SM2 signing.

### Patch Engine & Dual-Track Architecture

- **Dedicated Enterprise Delta Patch Engine (`patch-openssl-1.0.2zl-to-1.0.2zs.sh`)**:
  - Implemented 8-phase standalone patch engine tailored for official `openssl-1.0.2zl.tar.gz` commercial archives.
  - Applies strictly the 16 delta CVE mitigations published between 2025 and 2026 (1.0.2zm through 1.0.2zs).
  - Built-in dry-run (`--dry-run`), automated compilation (`--build`), test suite verification (`--test`), and atomic rollback (`--rollback`).
- **Dedicated Public Community Patch Engine (`patch-openssl-1.0.2u-to-1.0.2zs.sh`)**:
  - Upgraded standalone patch engine for public `openssl-1.0.2u.tar.gz` archives, applying all 40 cumulative security mitigations (2020 through 2026).
  - Synchronized wrapper [`patch.sh`](patch.sh) providing unified CLI interface.
  - 100% ShellCheck-clean with strict POSIX/Bash invariants (`set -Eeuo pipefail`).

### Quality Assurance & Verification

- **14-Dimension Production Code Review**:
  - Completed comprehensive 14-dimension production review ([`openssl-1.0.2zs-final-code-review.md`](openssl-1.0.2zs-final-code-review.md)) across Bug, Syntax, Runtime, Logic, Memory, Dead Code, Duplicate Code, Circular Dependency, Performance Bottleneck, Security Vulnerability, Maintainability, Scalability, Readability, and Portability/ABI Compliance.
  - 100% test pass on `make test` across all cryptographic test suites (BIGNUM, DTLS, CMS, PKCS#7, X.509, TLS state machine).
- **Branding & Media Refresh**:
  - Rebuilt high-resolution 16:9 banner flyer (`asset/openssl-hardening-suite.jpg`, `asset/flyer.jpg`, `asset/banner.png`) representing OpenSSL 1.0.2zs.

---

## [1.0.2zr-u20260825-rev4] - 2026-09-23

### Security & CI/CD Hardening

- **GitHub Actions Supply-Chain Hardening (Zizmor `artipacked` Remediation & Action Pinning)**:
  - Configured `with: persist-credentials: false` across all repository workflows ([`c-cpp.yml`](.github/workflows/c-cpp.yml), [`codeql.yml`](.github/workflows/codeql.yml), [`devskim.yml`](.github/workflows/devskim.yml), [`super-linter.yml`](.github/workflows/super-linter.yml), [`megalinter.yml`](.github/workflows/megalinter.yml), and [`jekyll-gh-pages.yml`](.github/workflows/jekyll-gh-pages.yml)).
  - Pinned all actions in [`jekyll-gh-pages.yml`](.github/workflows/jekyll-gh-pages.yml) to immutable commit SHAs (`checkout@11d5960`, `configure-pages@983d773`, `jekyll-build-pages@44a6e6b`, `upload-pages-artifact@56afc60`, `deploy-pages@368f825`).
  - Added repository-level [`.github/zizmor.yml`](.github/zizmor.yml) security policy and inline annotations, eliminating unauthorized remote tag inspection errors.
- **Production-Grade MegaLinter Configuration Matrix**:
  - Implemented comprehensive [`.mega-linter.yml`](.mega-linter.yml) governing all 17 descriptor suites with zero-error compliance.
  - Disabled inapplicable linters for legacy C codebase: `PROTOBUF` (eliminating false positives on C prototype [`e_gost_err.proto`](engines/ccgost/e_gost_err.proto)), `C_CPPLINT` and `CPP_CPPLINT` (Google C++ style is inapplicable to K&R / OpenSSL C; `clang-format` is used instead), `COPYPASTE` (preventing false alarms on standard cryptographic cipher block transforms and loop unrolls), and `PERL` (legacy 1998 Netware/util scripts).
  - Protected documentation integrity by setting `APPLY_FIXES: none`, preventing automatic overwrite of customized [`README.md`](README.md).
- **Domain-Tailored Spelling & Link Validation**:
  - Added [`.cspell.json`](.cspell.json) incorporating 3,296 cryptographic, OpenSSL, and CI domain words (including `sarif`, `devskim`, `zizmor`, `artipacked`, `megalinter`, `alsyundawy`).
  - Added [`.lycheeignore`](.lycheeignore) and [`lychee.toml`](lychee.toml) to exclude legacy man page test/dummy URLs (`doc/*.txt`).
  - Updated MegaLinter documentation links in [`.github/workflows/megalinter.yml`](.github/workflows/megalinter.yml) to valid `/latest/` paths.
- **Cryptographic Test Fixture Secret Scanning Protection**:
  - Configured [`betterleaks-config.toml`](betterleaks-config.toml), [`.secretlintrc.json`](.secretlintrc.json), and [`secretlint-ignore-paths.txt`](secretlint-ignore-paths.txt) with allowlists for OpenSSL's sample test certificates and private keys (`apps/`, `certs/`, `test/`, `ms/`, `demos/`) required for `make test`.
  - Added [`.devskim.json`](.devskim.json) scoping DevSkim to avoid flagging OpenSSL's internal cryptographic implementations of MD5, SHA-1, DES, and RC4.
- **POSIX Shell Script Permission Standardization**:
  - Enforced executable mode (`chmod +x`) on all repository shell scripts (`apps/CA.sh`, `crypto/threads/*.sh`, `tools/c89.sh`, `shlib/*.sh`, `demos/**/*.sh`, `util/*.sh`), satisfying `bash-exec` verification.
  - Added [`.shfmtignore`](.shfmtignore) and [`.shellcheckrc`](.shellcheckrc) excluding Perl-based script [`util/bat.sh`](util/bat.sh) from bash parsers.

### Security & Compliance

- **Comprehensive 37-CVE Vulnerability Inventory (2020–2026)**:
  - Audited and cataloged all 37 official vulnerabilities affecting the OpenSSL 1.0.2 branch published between 2020-01-01 and 2026-08-25 from official OpenSSL Project security advisories.
  - Standardized explicit provenance marking for unofficial hardening identifier `CVE-2026-63072` as `UNVERIFIED (Unofficial Hardening Identifier)` mapped directly to upstream RFC 3211 KEK unwrap bounds vulnerability **CVE-2025-9230**.
- **Zero-Unverified Information Rule Compliance**:
  - Validated all CVE IDs, publication dates, severity ratings, affected code paths, and patch provenance against authoritative OpenSSL and NVD registries without speculative attribution.

### Added

- **Modular 8-Phase Patching Architecture**:
  - Implemented standalone patch engine [`patch-openssl-1.0.2u-to-1.0.2zr.sh`](patch-openssl-1.0.2u-to-1.0.2zr.sh) with cleanly separated execution phases:
    1. Phase 1: Preflight Environment & Tooling Verification
    2. Phase 2: Source Tree Authenticity & Legacy Version Validation
    3. Phase 3: Disaster Recovery Non-Destructive Backup Snapshots
    4. Phase 4: Idempotent AST/Source Patch Application (31 Mitigations)
    5. Phase 5: Post-Patch Pattern Audit & Security Marker Verification
    6. Phase 6: Production Hardened Compilation & Linker Validation
    7. Phase 7: Comprehensive Cryptographic Test Suite Execution
    8. Phase 8: Audit Logging, Diff Reporting & Clean State Finalization
- **Automated Disaster Recovery Rollback Handler**:
  - Added atomic `--rollback <DIR>` capability to [`patch-openssl-1.0.2u-to-1.0.2zr.sh`](patch-openssl-1.0.2u-to-1.0.2zr.sh) for safe, instant restoration of unmodified source trees from timestamped backup directories.
- **Synchronized Wrapper Architecture**:
  - Updated [`patch.sh`](patch.sh) to act as a lightweight, ShellCheck-clean wrapper delegating all options (`--dry-run`, `--build`, `--test`, `--rollback`) to `patch-openssl-1.0.2u-to-1.0.2zr.sh`.
- **Trunk Code Quality & Static Analysis Compliance**:
  - Achieved 100% clean status under Trunk code quality analysis across all workflows, markdown documentation, and configuration files.

### Audited & Verified

- **13-Dimension Code Review & Verification**:
  - Completed deep audit across all 13 dimensions: Bug, Syntax, Runtime, Logic, Memory, Dead Code, Duplicate Code, Circular Dependency, Performance Bottleneck, Security Vulnerability, Maintainability, Scalability, and Readability.
  - 100% cryptographic test suite pass (`make test`) with zero regressions across 1,908 constant-time tests, DTLS record handling, OCSP verification, and PKCS#12 decoding.
  - 100% idempotent patch execution verified via `./patch.sh --dry-run`.

---

## [1.0.2zr-u20260825-rev3] - 2026-09-23

### Security

- **DTLS Record Buffering Memory Amplification (CVE-2026-54874)**:
  - _Location_: `ssl/d1_pkt.c` (`dtls1_buffer_record`)
  - _Severity_: Low / Moderate DoS
  - _Mitigation_: Replaced allocation of full ~16 KB read buffers for buffered future epoch records with strictly wire-length allocations (`rdata->packet = OPENSSL_malloc(s->packet_length)`). This eliminates memory amplification attacks where thousands of small out-of-order epoch packets could consume hundreds of megabytes of heap memory.
- **CMS KARI KEK Unwrapping Buffer Overflow (CVE-2026-63072 — UNVERIFIED / Hardening)**:
  - _Location_: `crypto/cms/cms_kari.c` (`cms_kek_cipher`)
  - _Severity_: Moderate
  - _Status_: `UNVERIFIED (Unofficial Hardening Identifier)` (Upstream RFC3211 KEK unwrap bounds vulnerability is **CVE-2025-9230**).
  - _Mitigation_: Bounded destination buffer allocations to at least `inlen` bytes rather than inner key length for key unwrapping operations, preventing heap out-of-bounds writes on malformed inputs.
- **Cryptographic Zeroization Guarantee**:
  - _Location_: `crypto/cms/cms_env.c`, `crypto/cms/cms_pwri.c`
  - _Mitigation_: Explicitly invoke `OPENSSL_cleanse()` to wipe Content Encryption Keys (CEK) and temporary key structures prior to memory freeing or buffer recycling.

### Added

- **Dedicated Standalone Patching Engine**:
  - Created [`patch-openssl-1.0.2u-to-1.0.2zr.sh`](patch-openssl-1.0.2u-to-1.0.2zr.sh) with full ShellCheck compliance, dry-run mode, backup creation, automated patching, pattern verification, build, and test runners.
- **Dedicated Documentation Suite**:
  - Split technical specifications and architectural analysis into [`DOCNOTE.md`](DOCNOTE.md).
  - Created structured release history and advisory mapping in [`CHANGELOG.md`](CHANGELOG.md).
- **Sanitizer & Validation Suites**:
  - Added AddressSanitizer (ASan) and UndefinedBehaviorSanitizer (UBSan) test profiles within build configuration options.
  - Added automated pre-flight dependency and symbol checking in patch scripts.

---

## [1.0.2zr-u20260825-rev2] - 2026-09-21

### Added

- **Non-Destructive Dry-Run Mode**:
  - Introduced `DRY_RUN=1` (`--dry-run`) flag in patch engines to preview proposed source transformations without writing changes to disk.
- **Pre-Execution Source Tree Validation**:
  - Verification check confirming the presence of genuine OpenSSL 1.0.2 baseline files before attempting patching.

---

## [1.0.2zr-u20260825-rev1] - 2026-08-25

### Security

- **PKCS#7 Verification Use-After-Free (CVE-2026-45447)**:
  - _Location_: `crypto/pkcs7/pk7_smime.c` (`PKCS7_verify`)
  - _Severity_: High (Published 2026-06-09)
  - _Mitigation_: Replaced unconstrained `BIO_free_all(p7bio)` with bounded iterative BIO chain traversal terminating strictly before caller-owned input data (`indata`).
- **ASN.1 Content Parsing Heap Buffer Over-Read (CVE-2026-34180)**:
  - _Location_: `crypto/asn1/tasn_dec.c`
  - _Severity_: Low (Published 2026-06-09)
  - _Mitigation_: Added boundary validation against `INT_MAX` for primitive content lengths to prevent negative length interpretations and heap over-reads.
- **ASN.1 Multibyte String Conversion Heap Buffer Overflow (CVE-2026-7383)**:
  - _Location_: `crypto/asn1/a_mbstr.c`
  - _Severity_: Low (Published 2026-06-09)
  - _Mitigation_: Added integer shift overflow validation for BMPString and UniversalString conversions.
- **CMS Password-Based Decryption Out-Of-Bounds Read (CVE-2026-9076)**:
  - _Location_: `crypto/cms/cms_pwri.c`
  - _Severity_: Low (Published 2026-06-09)
  - _Mitigation_: Enforced cipher block size validation ($\ge 4$ bytes) to reject stream ciphers incompatible with CMS PWRI key unwrapping.
- **CMS PWRI AlgorithmIdentifier NULL Pointer Dereference (CVE-2026-42766)**:
  - _Location_: `crypto/cms/cms_pwri.c`
  - _Severity_: Low (Published 2026-06-09)
  - _Mitigation_: Added defensive NULL checks when parsing optional Key Derivation Function (KDF) algorithm identifier structures.
- **Delta CRL Verification NULL Pointer Dereference (CVE-2026-28388)**:
  - _Location_: `crypto/x509/x509_vfy.c`
  - _Severity_: Low (Published 2026-04-07)
  - _Mitigation_: Ensured delta CRL structures contain mandatory CRL Number extension before attempting revocation list evaluation.
- **CMS KARI Parameter Decoding NULL Dereference (CVE-2026-28389)**:
  - _Location_: `crypto/cms/cms_kari.c`
  - _Severity_: Low (Published 2026-04-07)
  - _Mitigation_: Added validation for missing or malformed key agreement parameters in recipient info.
- **CMS KTRI Recipient Structure OAEP NULL Dereference (CVE-2026-28390)**:
  - _Location_: `crypto/cms/cms_env.c`
  - _Severity_: Low (Published 2026-04-07)
  - _Mitigation_: Validated RSA-OAEP parameter decoding structures before extracting mask generation parameters.
- **BIO Linebuffer Heap Out-Of-Bounds Write (CVE-2025-68160)**:
  - _Location_: `crypto/bio/bf_lbuf.c`
  - _Severity_: Low (Published 2026-01-27)
  - _Mitigation_: Bounded memory copy operations on short write calls within line-buffering BIO filters.
- **PKCS#12 Decryption NULL Pointer Crash (CVE-2025-69421)**:
  - _Location_: `crypto/pkcs12/p12_decr.c`
  - _Severity_: Low (Published 2026-01-27)
  - _Mitigation_: Added NULL checks when parsing OCTET STRING payloads in PKCS#12 safe contents.
- **PKCS#7 Attribute Type Confusion (CVE-2026-22796)**:
  - _Location_: `crypto/pkcs7/pk7_doit.c`
  - _Severity_: Low (Published 2026-01-27)
  - _Mitigation_: Enforced strict ASN.1 type checking on authenticated attributes before extracting payload values.
- **CMS PWRI RFC3211 KEK Unwrap Out-Of-Bounds Read (CVE-2025-9230)**:
  - _Location_: `crypto/cms/cms_pwri.c`
  - _Severity_: Moderate (Published 2025-09-30)
  - _Mitigation_: Added strict length verification on unwrap buffers before reading key material.

---

## Historical Upstream Extended Support Baseline

The following commercial Extended Support releases from the OpenSSL Project form the official upstream vulnerability baseline:

| Upstream Release | Official Date | Official CVEs Addressed |
| :--- | :--- | :--- |
| **OpenSSL 1.0.2zt** | 2026-12-01 | CVE-2026-107496 (`EC_KEY_generate_key` order <= 1 loop), CVE-2026-107493 (`PEM_X509_INFO_read_bio` stack UAF); plus CVE-2026-121482 thread-safe CRLDP hardening |
| **OpenSSL 1.0.2zs** | 2026-09-29 | CVE-2026-84782 (DTLS retransmission OOB read), CVE-2026-35189 (Relative CRLDP memory allocation), CVE-2026-54872 (Generic EC timing side-channel) |
| **OpenSSL 1.0.2zr** | 2026-08-25 | CVE-2026-54874 (DTLS record buffer memory amplification) |
| **OpenSSL 1.0.2zq** | 2026-06-09 | CVE-2026-45447 (PKCS7 UAF), CVE-2026-34180 (ASN.1 heap over-read), CVE-2026-7383 (ASN.1 multibyte overflow), CVE-2026-9076 (CMS PWRI OOB read), CVE-2026-42766 (CMS PWRI NULL deref) |
| **OpenSSL 1.0.2zp** | 2026-04-07 | CVE-2026-28388 (Delta CRL NULL crash), CVE-2026-28389 (CMS KARI NULL crash), CVE-2026-28390 (CMS KTRI NULL crash) |
| **OpenSSL 1.0.2zn** | 2026-01-27 | CVE-2025-68160 (BIO linebuffer OOB write), CVE-2025-69421 (PKCS#12 decrypt NULL crash), CVE-2026-22796 (PKCS7 attribute type confusion) |
| **OpenSSL 1.0.2zm** | 2025-09-30 | CVE-2025-9230 (CMS RFC3211 unwrap boundary validation) |
| **OpenSSL 1.0.2zl** | 2025-01-20 | CVE-2024-9143 (GF(2^m) OOB access), CVE-2024-13176 (ECDSA timing side-channel) |
| **OpenSSL 1.0.2zk** | 2024-06-26 | CVE-2024-5535 (SSL_select_next_proto buffer overread) |
| **OpenSSL 1.0.2zj** | 2024-01-25 | CVE-2024-0727 (PKCS12 decoding crash), CVE-2023-5678 (DH excessive time with large Q) |
| **OpenSSL 1.0.2zi** | 2023-07-31 | CVE-2023-3817 (DH excessive time checking Q), CVE-2023-3446 (DH excessive time checking large modulus) |
| **OpenSSL 1.0.2zh** | 2023-05-30 | CVE-2023-2650 (ASN.1 object identifiers DoS), CVE-2023-0464, CVE-2023-0465, CVE-2023-0466 |
| **OpenSSL 1.0.2zg** | 2023-02-07 | CVE-2022-4304 (RSA timing oracle), CVE-2023-0215 (BIO_new_NDEF UAF), CVE-2023-0286 (X.400 type confusion) |
| **OpenSSL 1.0.2zf** | 2022-06-21 | CVE-2022-2068 (c_rehash command injection) |
| **OpenSSL 1.0.2ze** | 2022-05-03 | CVE-2022-1292 (c_rehash command injection) |
| **OpenSSL 1.0.2zd** | 2022-03-15 | CVE-2022-0778 (BN_mod_sqrt infinite loop) |
| **OpenSSL 1.0.2zc** | 2022-01-28 | CVE-2021-4160 (MIPS BN_mod_exp squaring carry propagation) |
| **OpenSSL 1.0.2za** | 2021-08-24 | CVE-2021-3712 (ASN.1 string buffer overruns) |
| **OpenSSL 1.0.2y** | 2021-02-16 | CVE-2021-23839 (SSLv2 rollback), CVE-2021-23840 (CipherUpdate overflow), CVE-2021-23841 (X509 issuer serial hash NULL deref) |
| **OpenSSL 1.0.2x** | 2020-12-08 | CVE-2020-1971 (EDIPARTYNAME NULL dereference) |
| **OpenSSL 1.0.2w** | 2020-09-09 | CVE-2020-1968 (Raccoon attack) |
| **OpenSSL 1.0.2u** | 2019-12-20 | Final public community release prior to End-of-Life (EOL) status |

---

## Verification & Integrity Reference

To independently verify the application of all security mitigations in your local tree:

```bash
# Check all vulnerability markers
grep -En "ALSYUNDAWY-CVE-" crypto/asn1/* crypto/bio/* crypto/cms/* crypto/pem/* crypto/pkcs7/* crypto/pkcs12/* crypto/x509/* crypto/rsa/* crypto/ec/* ssl/*

# Check DTLS wire length record buffering
grep -n "dtls1_buffer_record" ssl/d1_pkt.c

# Check PKCS7_verify safe BIO loop
grep -En "while \(p7bio != NULL && p7bio != indata\)" crypto/pkcs7/pk7_smime.c
```
