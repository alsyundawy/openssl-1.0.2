<!-- markdownlint-disable-file MD033 MD041 -->

<p align="center">
  <a href="https://github.com/alsyundawy/openssl-1.0.2">
    <img src="asset/openssl-hardening-suite.jpg" alt="OpenSSL 1.0.2zt Hardened Suite Flyer" width="100%">
  </a>
</p>

<h1 align="center">🔐 OpenSSL 1.0.2 Security Hardened Fork</h1>

<h3 align="center">Production-Grade Unofficial Hardening &amp; CVE Mitigation Patchset for Legacy OpenSSL 1.0.2</h3>

<p align="center">
  <a href="https://github.com/alsyundawy/openssl-1.0.2/releases"><img src="https://img.shields.io/badge/Patch_Level-1.0.2zt--u20261201--rev1_(unofficial)-0284c7?style=for-the-badge&logo=openssl&logoColor=white" alt="Release"></a>
  <a href="https://github.com/alsyundawy/openssl-1.0.2"><img src="https://img.shields.io/badge/Status-Actively%20Hardened-2ea44f?style=for-the-badge&logo=githubactions&logoColor=white" alt="Maintenance Status"></a>
  <a href="DOCNOTE.md"><img src="https://img.shields.io/badge/Docs-DOCNOTE.md-0284c7?style=for-the-badge&logo=googledocs&logoColor=white" alt="DOCNOTE Documentation"></a>
  <a href="CHANGELOG.md"><img src="https://img.shields.io/badge/Changelog-CHANGELOG.md-238636?style=for-the-badge&logo=git&logoColor=white" alt="CHANGELOG"></a>
  <a href="https://openssl-library.org/news/vulnerabilities-1.0.2/"><img src="https://img.shields.io/badge/Security%20Patching-01%20Dec%202026-blueviolet?style=for-the-badge&logo=googlecloud&logoColor=white" alt="Security Updates"></a>
  <a href="https://en.wikipedia.org/wiki/ANSI_C"><img src="https://img.shields.io/badge/Standard-ANSI%20C89%20%2F%20C90-orange?style=for-the-badge&logo=c&logoColor=white" alt="C89 Strict"></a>
  <a href="DOCNOTE.md"><img src="https://img.shields.io/badge/Security-42%20CVEs%20Audited%20%26%20Hardened-red?style=for-the-badge&logo=securityscorecard&logoColor=white" alt="Security Hardened"></a>
  <a href="DOCNOTE.md"><img src="https://img.shields.io/badge/Test_Suite-Passing%20(All%20Tests)-success?style=for-the-badge&logo=checkmarx&logoColor=white" alt="Test Suite"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-Dual%20OpenSSL%20%26%20SSLeay-informational?style=for-the-badge&logo=open-source-initiative&logoColor=white" alt="License"></a>
</p>

<p align="center">
  A source-level, defensive hardening distribution of OpenSSL 1.0.2zt incorporating backported security mitigations from upstream Extended Support advisories through 1.0.2zt (December 1, 2026), built upon an authentic upstream 1.0.2zl vendor baseline.
</p>

<p align="center">
  <a href="https://github.com/alsyundawy/openssl-1.0.2/releases">
    <img src="https://img.shields.io/badge/🚀_Download_Latest_Patchset-u20261201--rev1-238636?style=for-the-badge&logo=github&logoColor=white" alt="Download Latest Release">
  </a>
  <a href="https://github.com/alsyundawy/openssl-1.0.2/tree/main">
    <img src="https://img.shields.io/badge/📦_Source_Tree-View_Main-0284c7?style=for-the-badge&logo=github&logoColor=white" alt="View Source Tree">
  </a>
</p>

> Designed and maintained by<br>
> **[`HARRY DERTIN SUTISNA ALSYUNDAWY (@alsyundawy)`](https://github.com/alsyundawy)** —<br>
> Built for legacy telecommunications, mission-critical industrial hardware, and legacy embedded appliances where migration to OpenSSL 3.0+ LTS is underway but requires immediate security hardening.
>
> 📦 **[`GitHub Releases`](https://github.com/alsyundawy/openssl-1.0.2/releases)** &nbsp;|&nbsp;
> 🏛️ **[`Technical Specifications (DOCNOTE.md)`](DOCNOTE.md)** &nbsp;|&nbsp;
> 📜 **[`Detailed Changelog (CHANGELOG.md)`](CHANGELOG.md)** &nbsp;|&nbsp;
> 🛡️ **[`Security Policy (SECURITY.md)`](SECURITY.md)** &nbsp;|&nbsp;
> 📰 **[`Release News (NEWS)`](NEWS)** &nbsp;|&nbsp;
> 💖 **[`Support via PayPal`](https://www.paypal.me/alsyundawy)** &nbsp;|&nbsp;
> 🇮🇩 **[`QRIS Donation`](#support--donation)**

---

## 🧭 Navigation

- [Author & Release Metadata](#author--release-metadata)
- [Documentation Ecosystem & Interconnections](#documentation-ecosystem--interconnections)
- [Overview & Upstream Provenance](#overview--upstream-provenance)
- [Status & Important Disclaimer](#status--important-disclaimer)
- [Implementation Workflows: Choose Your Path](#implementation-workflows-choose-your-path)
  - [Workflow A: Direct Compilation from this Pre-Hardened Source (Recommended)](#workflow-a-direct-compilation-from-this-pre-hardened-source-recommended)
  - [Workflow B1: Enterprise Patching from Official OpenSSL 1.0.2zl](#workflow-b1-enterprise-patching-from-official-openssl-102zl)
  - [Workflow B2: Public Patching from Untouched OpenSSL 1.0.2u](#workflow-b2-public-patching-from-untouched-openssl-102u)
  - [Automated Patching Engine Details](#automated-patching-engine-details)
- [Build Configuration & Compiler Hardening Flags](#build-configuration--compiler-hardening-flags)
  - [Recommended Hardened Configuration](#recommended-hardened-configuration)
  - [Production Hardened Build](#production-hardened-build)
  - [Sanitizer Debug Build (ASan / UBSan)](#sanitizer-debug-build-asan--ubsan)
  - [Configuration Hardening Flags Reference](#configuration-hardening-flags-reference)
  - [Linking Applications Against This Hardened Build](#linking-applications-against-this-hardened-build)
- [Key Hardening Details](#key-hardening-details)
  - [1. PEM Stack Append Use-After-Free (CVE-2026-107493)](#1-pem-stack-append-use-after-free-cve-2026-107493)
  - [2. EC Key Generation Infinite Loop on Group Order <= 1 (CVE-2026-107496)](#2-ec-key-generation-infinite-loop-on-group-order--1-cve-2026-107496)
  - [3. Thread-Safe CRLDP Relative Name Parsing & Bounds (CVE-2026-35189 / CVE-2026-121482)](#3-thread-safe-crldp-relative-name-parsing--bounds-cve-2026-35189--cve-2026-121482)
  - [4. DTLS Handshake Retransmission & Memory Safety (CVE-2026-84782)](#4-dtls-handshake-retransmission--memory-safety-cve-2026-84782)
  - [5. Generic EC Scalar Multiplication Constant-Time Ladder (CVE-2026-54872)](#5-generic-ec-scalar-multiplication-constant-time-ladder-cve-2026-54872)
  - [6. DTLS Future Epoch Buffering (CVE-2026-54874)](#6-dtls-future-epoch-buffering-cve-2026-54874)
  - [7. CMS RFC 3211 KEK Unwrap Length Validation (CVE-2025-9230)](#7-cms-rfc-3211-kek-unwrap-length-validation-cve-2025-9230)
  - [8. PKCS#7 Verification Use-After-Free (CVE-2026-45447)](#8-pkcs7-verification-use-after-free-cve-2026-45447)
- [Comprehensive CVE Mitigation Matrix (42 Audited Official CVEs + Hardening)](#comprehensive-cve-mitigation-matrix-42-audited-official-cves--hardening)
- [Code Review & Verification Summary](#code-review--verification-summary)
- [Executing the Cryptographic Test Suite](#executing-the-cryptographic-test-suite)
- [Repository Architecture](#repository-architecture)
- [Manual Verification & Audit Checklist](#manual-verification--audit-checklist)
- [Contributing](#contributing)
- [Maintainer & Contact](#maintainer--contact)
- [Support & Donation](#support--donation)
- [License](#license)

---

## Author & Release Metadata

| Metadata Field              | Specification & Value                                                                  |
| :-------------------------- | :------------------------------------------------------------------------------------- |
| **Original Author**         | The OpenSSL Project & Eric A. Young, Tim J. Hudson                                     |
| **Author / Maintainer**     | alsyundawy (༺ Initial H ༻) &lt;[alsyundawy@gmail.com](mailto:alsyundawy@gmail.com)&gt; |
| **Organization**            | Alsyundawy IT Solution                                                                 |
| **Website**                 | <https://www.alsyundawy.com>                                                           |
| **GitHub**                  | <https://github.com/alsyundawy>                                                        |
| **Location**                | DKI Jakarta, Indonesia                                                                 |
| **Vendor Baseline**         | `1.0.2zl official` (VMware Photon OS 3 `.src.rpm`, SHA-512 `ea965ec9...`)              |
| **Hardened Target**         | `1.0.2zt` (`OPENSSL_VERSION_NUMBER 0x100022efL`)                                       |
| **Release Version**         | `1.0.2zt-u20261201-rev1`                                                               |
| **Release Date**            | `2026-12-01`                                                                           |
| **Trust Anchor GPG Key**    | `158D99DF8D57040AA8E0EDA58F353DF9007A2BB4`                                             |
| **Technical Documentation** | [`DOCNOTE.md`](DOCNOTE.md) (Complete 42-CVE Audit + Hardening & Review)                |
| **Release Changelog**       | [`CHANGELOG.md`](CHANGELOG.md) (Detailed Semantic Versioning & History)                |
| **Security Policy**         | [`SECURITY.md`](SECURITY.md) (Vulnerability Reporting & Supported Releases)            |

---

## Documentation Ecosystem & Interconnections

This repository provides five specialized, mutually referenced documentation specifications:

| Document                                                                       | Primary Focus                  | Target Audience               | Key Contents                                                      |
| :----------------------------------------------------------------------------- | :----------------------------- | :---------------------------- | :---------------------------------------------------------------- |
| [`README.md`](README.md)                                                       | Project Gateway & Build Manual | Developers & Sysadmins        | Workflows A, B1 & B2, build guide, CVE matrix, installation       |
| [`DOCNOTE.md`](DOCNOTE.md)                                                     | Deep Technical Architecture    | Security Auditors & SREs      | 42-CVE audit + hardening table, memory bounds analysis, rollback  |
| [`CHANGELOG.md`](CHANGELOG.md)                                                 | Semantic Revision History      | Release Engineers & Packagers | Granular diffs (`rev1`), 1.0.2zl rebase, MegaLinter               |
| [`openssl-1.0.2zt-final-code-review.md`](openssl-1.0.2zt-final-code-review.md) | Production Code Review         | Security Auditors & QA Leads  | 30-pillar / 7-tier review, test evidence, C89 validation          |
| [`SECURITY.md`](SECURITY.md)                                                   | Security Policy & Reporting    | Security Teams & Researchers  | Supported releases, security invariants, disclosure SLA           |

---

## Overview & Upstream Provenance

The **OpenSSL 1.0.2** series is one of the most historically prevalent cryptographic toolkits in internet infrastructure. While the public upstream OpenSSL Project marked the 1.0.2 branch End-of-Life (EOL) on December 31, 2019, thousands of legacy production deployments, telecommunications switches, medical devices, and embedded appliances cannot instantaneously transition to modern branches without complete operating system or hardware replacement.

This repository provides an **independently maintained, production-grade defensive hardening layer** for OpenSSL 1.0.2zt:

- **Vendor Baseline Provenance**:
  Rebased cleanly on authentic commercial source `openssl-1.0.2zl.tar.gz` (VMware Photon OS 3 official release, SHA-512 `ea965ec91e2aa0b3ee1e479c3c130efae93f7cbb1fa89551c6c52643a3ab80613866299f0da9fa979148d88e0780f2d908ba6abce79c4a037abf3e9a1175ec0a`), ensuring official upstream vendor integrity through version 1.0.2zl.
- **Extended Hardening to 1.0.2zt**:
  Backports all vulnerability resolutions published through **December 1, 2026** (advisories targeting extended support branches 1.0.2zm through 1.0.2zt), plus thread-safe bounded relative CRLDP hardening (`CVE-2026-121482`).
- **Standards & Compatibility**:
  All patches adhere strictly to **ANSI C (C89/C90)**, preserving full binary interface (ABI) and API compatibility with existing libraries and applications linked against OpenSSL 1.0.2.

---

## Status & Important Disclaimer

> [!WARNING]
> **This is an unofficial community hardening distribution.**
>
> - This repository is **not** endorsed by or affiliated with the OpenSSL Project.
> - This release does **not** claim to be an official OpenSSL proprietary release (which are builds reserved for commercial Premium Support contract holders).
> - This patchset is intended solely for **legacy bridge operations and defense-in-depth maintenance** while active migration plans to OpenSSL 3.0+ LTS or 3.5+ LTS are executed.

Expected runtime version string:

```text
OpenSSL 1.0.2zt-alsyundawy-u20261201  1 Dec 2026
```

---

## Implementation Workflows: Choose Your Path

To ensure complete clarity for all developers, sysadmins, and packaging engineers, this project supports three distinct implementation pathways:

| Implementation Workflow | Target Scenario | Input Source Needed | Execution Summary |
| :--- | :--- | :--- | :--- |
| **Workflow A: Direct Build (Recommended)** | Fastest setup, containers, local builds | This repository (already pre-hardened on 1.0.2zl) | Run `./config ... && make && make test` (no patch script needed) |
| **Workflow B1: Enterprise Patching (from 1.0.2zl)** | Enterprise with official 1.0.2zl archive | Clean official `openssl-1.0.2zl.tar.gz` | Run `./patch-openssl-1.0.2zl-to-1.0.2zt.sh` (18 official delta CVEs + hardening) |
| **Workflow B2: Public Patching (from 1.0.2u)** | Air-gapped audits, distro PKG packaging | Clean official `openssl-1.0.2u.tar.gz` | Run `./patch-openssl-1.0.2u-to-1.0.2zt.sh` (42 cumulative CVEs + hardening) |

```text
┌─────────────────────────────────────────────────────────────────────────────┐
│                       CHOOSE YOUR IMPLEMENTATION PATH                       │
├──────────────────────────────────────┬──────────────────────────────────────┤
│  WORKFLOW A: DIRECT COMPILATION      │  WORKFLOW B: IN-TREE PATCHING        │
│  (Clone & Build Pre-Hardened Tree)   │  (Patch Untouched Vendor Archive)    │
├──────────────────────────────────────┼──────────────────────────────────────┤
│ 1. git clone ...                     │ [B1 - Enterprise 1.0.2zl]            │
│ 2. ./config [hardening options]      │ 1. Download openssl-1.0.2zl.tar.gz   │
│ 3. make depend && make               │ 2. Run ./patch-openssl-1.0.2zl-to-   │
│ 4. make test                         │    1.0.2zt.sh --build --test         │
│ 5. sudo make install                 │                                      │
│                                      │ [B2 - Public 1.0.2u]                 │
│                                      │ 1. Download openssl-1.0.2u.tar.gz    │
│                                      │ 2. Run ./patch.sh --build --test     │
│ * No patching scripts required!      │ * Auto-creates backup & rollback!    │
└──────────────────────────────────────┴──────────────────────────────────────┘
```

### Workflow A: Direct Compilation from this Pre-Hardened Source (Recommended)

In this Git repository, **all 18 official delta security mitigations (`1.0.2zm`–`1.0.2zt`) and defense-in-depth hardening fixes are already permanently applied to the C source files** on top of the authentic 1.0.2zl baseline (covering all 42 official 1.0.2 CVEs from 2020 through December 2026). You do not need to run any patch script:

```bash
# 1. Clone this repository
git clone https://github.com/alsyundawy/openssl-1.0.2.git
cd openssl-1.0.2

# 2. Configure with recommended security hardening options
./config shared \
  no-ssl2 no-ssl3 no-comp no-zlib no-weak-ssl-ciphers \
  -DOPENSSL_NO_HEARTBEATS

# 3. Update build dependencies and compile in parallel
make depend
make -j"$(nproc 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo 4)"

# 4. Verify cryptographic correctness across all test suites
make test

# 5. (Optional) Install to target system prefix (default: /usr/local/ssl)
sudo make install
```

### Workflow B1: Enterprise Patching from Official OpenSSL 1.0.2zl

Both the authentic `openssl-1.0.2zl.tar.gz` archive and the patch engine are available directly from the [GitHub Release](https://github.com/alsyundawy/openssl-1.0.2/releases/tag/1.0.2zt-u20261201-rev1):

```bash
# 1. Download official openssl-1.0.2zl archive from release assets
curl -fsSL -O https://github.com/alsyundawy/openssl-1.0.2/releases/download/1.0.2zt-u20261201-rev1/openssl-1.0.2zl.tar.gz
tar -xzf openssl-1.0.2zl.tar.gz
cd openssl-1.0.2zl

# 2. Download and execute the 1.0.2zl -> 1.0.2zt delta engine
curl -fsSL -O https://raw.githubusercontent.com/alsyundawy/openssl-1.0.2/main/patch-openssl-1.0.2zl-to-1.0.2zt.sh
chmod +x patch-openssl-1.0.2zl-to-1.0.2zt.sh

# 3. Verify and apply 18 official delta security mitigations + hardening (2025-2026)
./patch-openssl-1.0.2zl-to-1.0.2zt.sh --dry-run
./patch-openssl-1.0.2zl-to-1.0.2zt.sh --build --test
```

### Workflow B2: Public Patching from Untouched OpenSSL 1.0.2u

Both the authentic `openssl-1.0.2u.tar.gz` archive and the patch engine are available directly from the [GitHub Release](https://github.com/alsyundawy/openssl-1.0.2/releases/tag/1.0.2zt-u20261201-rev1):

```bash
# 1. Download the authentic upstream OpenSSL 1.0.2u archive from release assets
curl -fsSL -O https://github.com/alsyundawy/openssl-1.0.2/releases/download/1.0.2zt-u20261201-rev1/openssl-1.0.2u.tar.gz
tar -xzf openssl-1.0.2u.tar.gz
cd openssl-1.0.2u

# 2. Download the standalone patch automation engine
curl -fsSL -O https://raw.githubusercontent.com/alsyundawy/openssl-1.0.2/main/patch.sh
curl -fsSL -O https://raw.githubusercontent.com/alsyundawy/openssl-1.0.2/main/patch-openssl-1.0.2u-to-1.0.2zt.sh
chmod +x patch.sh patch-openssl-1.0.2u-to-1.0.2zt.sh

# 3. Perform a safe, read-only preflight dry-run (no disk modifications)
./patch.sh --dry-run

# 4. Apply all 42 cumulative official security mitigations + hardening (2020-2026)
./patch.sh --build --test
```

#### Disaster Recovery & Rollback

If you need to revert patched files back to their pristine upstream state:

```bash
# Automated atomic rollback
./patch-openssl-1.0.2zl-to-1.0.2zt.sh --rollback .openssl102zt-from-zl-backup-YYYYMMDD-HHMMSS

# Or manual copy restoration
cp -a .openssl102zt-from-zl-backup-YYYYMMDD-HHMMSS/* .
```

### Automated Patching Engine Details

- **[`patch-openssl-1.0.2zl-to-1.0.2zt.sh`](patch-openssl-1.0.2zl-to-1.0.2zt.sh)**: Dedicated engine for authentic `1.0.2zl` / `1.0.2zs` trees applying the 18 official delta CVE mitigations (`1.0.2zm`–`1.0.2zt`), defense-in-depth hardening (`CVE-2026-63072`, `CVE-2026-121482`), regression tests, `--version`, and atomic `--rollback` (with `DOCNOTE.md` state tracking).
- **[`patch-openssl-1.0.2u-to-1.0.2zt.sh`](patch-openssl-1.0.2u-to-1.0.2zt.sh)**: Dedicated engine for `1.0.2u` (and `1.0.2zr` / `1.0.2zs`) trees applying all 42 cumulative official CVE mitigations (`2020–2026`), defense-in-depth hardening, regression tests, `--version`, and safe non-mutating `--dry-run`.
- **[`patch.sh`](patch.sh)**: ShellCheck (`--norc`) & `shfmt`-clean dispatcher supporting `[OPTIONS] [SOURCE_DIR]` cross-directory invocation (`--dry-run`, `--build`, `--test`, `--rollback`, `--version`) that detects target versions strictly without silent downgrade fallbacks.
- **Repository Shell Script Hardening**: All **42** genuine POSIX/Bash `*.sh` scripts across the repository (`patch*.sh`, `apps/CA.sh`, `tools/c89.sh`, `util/*`, `shlib/*`, `demos/*`, `crypto/threads/*`, `test/smime-certs/mksmime-certs.sh`) are hardened against CWE-426/427 empty library path colons, CWE-78 command injection, and CWE-377 static temp files, and pass `shellcheck --norc`, `shfmt -d`, and syntax checks cleanly (`util/bat.sh` remains untouched as legacy Perl).
- Historical target scripts ([`patch-openssl-1.0.2zl-to-1.0.2zs.sh`](patch-openssl-1.0.2zl-to-1.0.2zs.sh), [`patch-openssl-1.0.2u-to-1.0.2zs.sh`](patch-openssl-1.0.2u-to-1.0.2zs.sh), [`patch-openssl-1.0.2u-to-1.0.2zr.sh`](patch-openssl-1.0.2u-to-1.0.2zr.sh)) are strictly isolated to their named targets (`1.0.2zs` and `1.0.2zr` respectively) with distinct SHA-256 digests and downgrade protection.

#### Release `1.0.2zt-u20261201-rev1` Asset Checksums (`SHA-256`)

| Asset File | Size (Bytes) | SHA-256 Digest |
| :--- | :---: | :--- |
| `openssl-1.0.2zt.tar.gz` | 5,428,388 | `8c172ee556fd77d7dd6f0c6575fbc5968020d1a89e61f6263d5cf84cb2e78ef0` |
| `patch.sh` | 2,158 | `5f98f5c4a9cf26ee5ec9fca4b05ed45d0c8f8ed1cd74e2267a16d00e8e44e274` |
| `patch-openssl-1.0.2u-to-1.0.2zt.sh` | 120,996 | `148b1e30b0a849e6ac78c10eeeb8ebed0ed9fcb906ad24797f291d6dde7a2e9e` |
| `patch-openssl-1.0.2zl-to-1.0.2zt.sh` | 92,260 | `7dcb380f33b6beb2d043caac40b541f13c8ae30234ddd5e8c4ecd394f0af9096` |
| `openssl-1.0.2zt-final-code-review.md` | 13,049 | `03402a07f5ee16cf4ac9c166d51a497511f55adca4e7fe7615bc8cdeaf8de1dc` |
| `openssl-1.0.2u.tar.gz` | 5,355,412 | `ecd0c6ffb493dd06707d38b14bb4d8c2288bb7033735606569d8f90f89669d16` |
| `openssl-1.0.2zl.tar.gz` | 5,375,345 | `065bb8e3c022390ab580f2df049e0cce48f4e0012f22a116448fa66631f9c40e` |

> Historical `1.0.2zs-u20260929-rev1` release assets updated in sync: `openssl-1.0.2zs.tar.gz` (`5,420,741` bytes, `095ec86bae12cceb2ed54c8ef227f49549dba0450878df2c52d300f6a75cc104`), `patch-openssl-1.0.2u-to-1.0.2zr.sh` (`63a2a1f9be9dfc637dd9c3d4254d9788cceb7dd2a138cb2f515be6ba069e236b`), `patch-openssl-1.0.2u-to-1.0.2zs.sh` (`050b554f12a8af7259a67b45cd88a23710f030941b89509a00c0e8fc5d9a45f8`), and `patch-openssl-1.0.2zl-to-1.0.2zs.sh` (`e38b4ff30c6278669a3d53687b4cd10a91e3e7b97a34d6a72a1885eb85ba2467`).

---

## Build Configuration & Compiler Hardening Flags

### Recommended Hardened Configuration

```bash
./config shared \
  no-ssl2 no-ssl3 no-comp no-zlib no-weak-ssl-ciphers \
  -DOPENSSL_NO_HEARTBEATS
```

> [!TIP]
> On 64-bit macOS systems where `./config` may default to 32-bit compilation, use `./Configure darwin64-x86_64-cc shared no-ssl2 no-ssl3 no-comp no-zlib no-weak-ssl-ciphers -DOPENSSL_NO_HEARTBEATS`.

### Production Hardened Build

Build with modern compiler protection flags:

```bash
make clean || true

./config shared \
  no-ssl2 no-ssl3 no-comp no-zlib no-weak-ssl-ciphers \
  -O2 -fstack-protector-strong -D_FORTIFY_SOURCE=2 \
  -Wformat -Wformat-security \
  -DOPENSSL_NO_HEARTBEATS

make depend
make -j"$(nproc 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo 4)"
make test
```

### Sanitizer Debug Build (ASan / UBSan)

```bash
make clean || true

./config \
  no-ssl2 no-ssl3 no-comp no-zlib no-weak-ssl-ciphers \
  -g -O1 -fno-omit-frame-pointer \
  -fsanitize=address,undefined \
  -DOPENSSL_NO_HEARTBEATS

make depend
make -j"$(nproc 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo 4)"
make test
```

### Configuration Hardening Flags Reference

| Configuration Flag | Security Benefit & Protection Scope |
| :--- | :--- |
| `no-ssl2` | Completely disables the obsolete, cryptographically broken SSLv2 protocol. |
| `no-ssl3` | Disables SSLv3 to eliminate vulnerability to POODLE attacks. |
| `no-comp` | Disables TLS-level compression to neutralize CRIME attack side-channels. |
| `no-zlib` | Prevents linking against external zlib libraries, eliminating external decompression flaws. |
| `no-weak-ssl-ciphers` | Removes DES, 3DES, RC4, MD5, and export ciphers from the default cipher list. |
| `-DOPENSSL_NO_HEARTBEATS` | Completely eliminates TLS Heartbeats, guaranteeing immunity against Heartbleed (CVE-2014-0160). |

### Linking Applications Against This Hardened Build

```bash
export CFLAGS="-I/usr/local/ssl/include"
export LDFLAGS="-L/usr/local/ssl/lib -Wl,-rpath,/usr/local/ssl/lib"
export PKG_CONFIG_PATH="/usr/local/ssl/lib/pkgconfig"

# Verification of linked library banner
/usr/local/ssl/bin/openssl version -a
```

---

## Key Hardening Details

### 1. PEM Stack Append Use-After-Free (CVE-2026-107493)

When `PEM_X509_INFO_read_bio()` (or `PEM_X509_INFO_read()`) appended entries to a caller-supplied non-`NULL` `STACK_OF(X509_INFO) *sk`, any parse failure freed the entire stack contents including entries belonging to the caller. In `crypto/pem/pem_info.c`, we track the initial stack depth (`preserve_cnt`) and pop/free only newly pushed items during error cleanup:

```c
/* Preserve caller-owned entries on parse failure (crypto/pem/pem_info.c) */
while (ret != NULL && sk_X509_INFO_num(ret) > preserve_cnt)
    X509_INFO_free(sk_X509_INFO_pop(ret));
```

### 2. EC Key Generation Infinite Loop on Group Order <= 1 (CVE-2026-107496)

An EC group whose order is `<= 1` caused `BN_rand_range(priv_key, order)` to return `0` on every iteration inside `EC_KEY_generate_key()`, stalling indefinitely. We reject invalid group orders explicitly in `crypto/ec/ec_key.c`:

```c
if (BN_cmp(order, BN_value_one()) <= 0) {
    ECerr(EC_F_EC_KEY_GENERATE_KEY, EC_R_INVALID_GROUP_ORDER);
    goto err;
}
```

### 3. Thread-Safe CRLDP Relative Name Parsing & Bounds (CVE-2026-35189 / CVE-2026-121482)

During X.509 extension caching, `setup_dp()` deferred `DIST_POINT_set_dpname()` computation for relative distribution points (`CVE-2026-35189`). In `1.0.2zt`, `crypto/x509/x509_vfy.c` also eliminates lazy mutation of `dp->distpoint->dpname` across shared `X509` structures (`CVE-2026-121482` hardening) by computing per-verification relative names via `get_crldp_full_names()` and `crldp_full_name()` while enforcing `MAX_DP_NAMES` (`16`):

```c
/* Thread-safe per-verification CRLDP resolution in crypto/x509/x509_vfy.c */
if (dp->distpoint != NULL && dp->distpoint->type == 1) {
    if (*crldp_names == NULL) {
        *crldp_names = get_crldp_full_names(x, vfy_cb_err);
        if (*crldp_names == NULL)
            return 0;
    }
    dpname = sk_X509_NAME_value(*crldp_names, i);
}
```

### 4. DTLS Handshake Retransmission & Memory Safety (CVE-2026-84782)

In non-blocking DTLS transports, a handshake message write can suspend mid-way (returning `WANT_WRITE`) leaving `s->init_off` non-zero. If the DTLS retransmission timer expires while a write is paused, `dtls1_retransmit_message` re-sent the earlier message without resetting `s->init_off` to zero, reading trailing heap data or out-of-bounds bytes and transmitting them in plaintext.

```c
/* Hardened DTLS retransmit initialization in ssl/d1_both.c */
s->init_off = 0;
```

And in `ssl/d1_lib.c` (`dtls1_handle_timeout`):

```c
/* Guard against corrupting in-flight partial writes */
if (s->init_off != 0 || s->init_num != 0)
    return 0;
```

### 5. Generic EC Scalar Multiplication Constant-Time Ladder (CVE-2026-54872)

Generic elliptic curve scalar multiplication on non-NIST curves normalized leading zeros, creating timing side-channels during ECDSA/SM2 private key operations.

```c
/* Constant-time fixed limb width in crypto/ec/ec_mult.c */
while (k->top < group_top + 2)
    k->d[k->top++] = 0;
while (lambda->top < group_top + 2)
    lambda->d[lambda->top++] = 0;
BN_set_flags(k, BN_FLG_CONSTTIME | BN_FLG_FIXED_TOP);
BN_set_flags(lambda, BN_FLG_CONSTTIME | BN_FLG_FIXED_TOP);
```

### 6. DTLS Future Epoch Buffering (CVE-2026-54874)

Allocates strictly the wire length of record payloads instead of retaining full ~16KB read buffers for up to 100 future-epoch records, neutralizing memory amplification DoS:

```c
/* Wire-length record allocation in ssl/d1_pkt.c */
rdata->packet = OPENSSL_malloc(s->packet_length);
memcpy(rdata->packet, s->packet, s->packet_length);
rdata->packet_length = s->packet_length;
```

### 7. CMS RFC 3211 KEK Unwrap Length Validation (CVE-2025-9230)

Enforces strict block boundary checks and length validation on unwrap destination buffers in `crypto/cms/cms_pwri.c` prior to symmetric key extraction, preventing heap buffer over-reads.

```c
/* Bounds verification in crypto/cms/cms_pwri.c */
if (inlen < 4 || (inlen % blocksize) != 0) {
    CMSerr(CMS_F_CMS_RECIPIENTINFO_PWRI_CRYPT, CMS_R_CIPHER_INITIALISATION_ERROR);
    return 0;
}
```

### 8. PKCS#7 Verification Use-After-Free (CVE-2026-45447)

Iterative BIO cleanup loop popping only library-owned BIO instances, sparing caller-owned `indata`:

```c
/* Safe BIO unwinding in crypto/pkcs7/pk7_smime.c */
while (p7bio != NULL && p7bio != indata) {
    BIO *next = BIO_pop(p7bio);
    BIO_free(p7bio);
    p7bio = next;
}
```

---

## Comprehensive CVE Mitigation Matrix (42 Audited Official CVEs + Hardening)

The table below summarizes the 42 official vulnerabilities affecting OpenSSL 1.0.2 published by the OpenSSL Project between 2020-01-01 and 2026-12-01 (plus defense-in-depth `CVE-2026-121482` hardening on the `CVE-2026-35189` backport):

| CVE Identifier | Severity | Affected Subsystem | Vulnerability Description & Mitigation Strategy |
| :--- | :--- | :--- | :--- |
| **CVE-2026-107493** | Low | PEM Reader (`crypto/pem/pem_info.c`) | Use-after-free when appending to a non-NULL stack fails in `PEM_X509_INFO_read_bio()`. Mitigated by preserving caller entries (`preserve_cnt`) during error cleanup. |
| **CVE-2026-107496** | Low | EC Keygen (`crypto/ec/ec_key.c`) | Infinite loop in `EC_KEY_generate_key()` on EC group order <= 1. Mitigated by explicit `EC_R_INVALID_GROUP_ORDER` check before key sampling. |
| **CVE-2026-121482** | Low (Hardening) | X.509 CRLDP (`crypto/x509/x509_vfy.c`) | Non-thread-safe shared `dp->distpoint->dpname` mutation & unbounded relative DPs from deferred `CVE-2026-35189`. Mitigated by per-verification `crldp_names` and `MAX_DP_NAMES` (`16`). |
| **CVE-2026-84782** | High | DTLS Handshake (`ssl/d1_both.c`, `ssl/d1_lib.c`) | Stale `init_off` buffer offset on timeout causing heap out-of-bounds read and transmission. Mitigated by explicit offset reset and partial write state guard. |
| **CVE-2026-35189** | Low/Mod | X.509 CRLDP (`crypto/x509v3/`, `crypto/x509/`) | Excessive memory allocation parsing relative CRLDP names. Mitigated by on-demand computation and entry limits. |
| **CVE-2026-54872** | Low/Mod | EC Primitives (`crypto/ec/ec_mult.c`) | Timing side-channel in generic scalar ladder for non-NIST curves. Mitigated by constant-time fixed limb width padding. |
| **CVE-2026-54874** | Low | DTLS Record Layer (`ssl/d1_pkt.c`) | Future epoch record buffering memory amplification. Mitigated by wire-length allocation. |
| **CVE-2026-45447** | High | PKCS#7 (`crypto/pkcs7/pk7_smime.c`) | Heap use-after-free on `indata` BIO. Mitigated by bounded iterative BIO pop traversal. |
| **CVE-2026-34180** | Moderate | ASN.1 Parser (`crypto/asn1/tasn_dec.c`) | Primitive content length integer overflow. Mitigated by bounds checks against `INT_MAX`. |
| **CVE-2026-7383** | Moderate | ASN.1 String (`crypto/asn1/a_mbstr.c`) | Heap out-of-bounds write in multibyte string conversion. Mitigated by bit-shift overflow checks. |
| **CVE-2026-9076** | Moderate | CMS PWRI (`crypto/cms/cms_pwri.c`) | Stream cipher misuse in RFC 3211 unwrap. Mitigated by requiring cipher block size $\ge 4$. |
| **CVE-2026-42766** | Moderate | CMS Password (`crypto/cms/cms_pwri.c`) | NULL pointer dereference on omitted KDF structure. Mitigated by algorithm identifier checks. |
| **CVE-2026-28388** | Moderate | X.509 Verification (`crypto/x509/x509_vfy.c`) | NULL pointer crash on Delta CRL missing CRL number. Mitigated by extension validation. |
| **CVE-2026-28389** | Moderate | CMS KARI (`crypto/cms/cms_kari.c`) | Missing parameters crash during KARI decryption. Mitigated by parameter presence checks. |
| **CVE-2026-28390** | Moderate | CMS KTRI (`crypto/cms/cms_env.c`) | Missing algorithm structure in KeyTransportRecipientInfo. Mitigated by algorithm pointer check. |
| **CVE-2025-68160** | Moderate | BIO Linebuffer (`crypto/bio/bf_lbuf.c`) | Heap out-of-bounds write on short write. Mitigated by bounded slice copying. |
| **CVE-2025-69421** | Moderate | PKCS#12 (`crypto/pkcs12/p12_decr.c`) | NULL pointer dereference in encrypted data. Mitigated by explicit NULL check before dereference. |
| **CVE-2026-22796** | Moderate | PKCS#7 Attributes (`crypto/pkcs7/pk7_doit.c`) | Type confusion crash on non-OCTET STRING attribute. Mitigated by explicit type validation. |
| **CVE-2025-9230** | Moderate | CMS PWRI (`crypto/cms/cms_pwri.c`) | RFC 3211 KEK unwrap out-of-bounds read. Mitigated by bound-checked length comparisons. |
| **CVE-2024-13176** | Low | ECDSA (`crypto/bn/`) | Timing side-channel in ECDSA signature computation. Mitigated by constant-time fixed-top arithmetic. |
| **CVE-2024-9143** | Low | EC GF(2^m) (`crypto/ec/`) | Invalid low-level GF($2^m$) polynomial parameters leading to OOB memory access. Mitigated by parameter validation. |
| **CVE-2020-1968 - CVE-2024-5535** | Various | Core Crypto, ASN.1, TLS | 22 earlier upstream vulnerabilities (Raccoon attack, EDIPARTYNAME, Bleichenbacher, etc.) fully resolved in baseline. |

> [!TIP]
> For the complete 42-CVE authoritative audit (+ hardening) covering all OpenSSL 1.0.2 vulnerabilities published from 2020 through 2026, consult [`DOCNOTE.md`](DOCNOTE.md).

---

## Code Review & Verification Summary

Based on our comprehensive production audit ([`openssl-1.0.2zt-final-code-review.md`](openssl-1.0.2zt-final-code-review.md)):

| Dimension | Verification Evidence | Result |
| :--- | :--- | :--- |
| **1. Bug Review** | Boundary checks in DTLS buffer offsets; stack depth bounds in PEM reader; order <= 1 guards in EC keygen; thread-safe CRLDP lookups | :white_check_mark: PASSED |
| **2. Syntax Review** | 100% ANSI C89 / ISO C90 compliant. All variable declarations scoped at block entry. 42/42 repository shell scripts pass `shellcheck --norc`, `shfmt -d`, and `bash -n`/`sh -n` | :white_check_mark: PASSED |
| **3. Runtime Review** | Shared libraries link cleanly; version banner verified (`OpenSSL 1.0.2zt-alsyundawy-u20261201  1 Dec 2026`); 100% `make test` pass | :white_check_mark: PASSED |
| **4. Logic Review** | DTLS write state machine protected during partial writes; caller PEM stack entries preserved across failure cleanup | :white_check_mark: PASSED |
| **5. Memory Review** | CWE-416 (PEM stack UAF) eliminated; CWE-770 (`MAX_DP_NAMES=16`) enforced; CWE-125 eliminated; zero memory leaks across test passes | :white_check_mark: PASSED |
| **6. Dead Code Review** | Legacy shared `dpname` mutation cleanly replaced; zero orphan code or debug remnants | :white_check_mark: PASSED |
| **7. Duplicate Code Review** | Relative issuer resolution consolidated into `crldp_full_name()` in `x509_vfy.c`; zero copy-paste redundancy | :white_check_mark: PASSED |
| **8. Circular Dependency** | Header tree dependency graphs verified acyclic (DAG); zero cyclic includes between `crypto/` and `ssl/` | :white_check_mark: PASSED |
| **9. Performance Bottleneck** | Relative CRLDP full names built once per certificate check ($O(D + C)$ instead of $O(D \cdot C)$); bounded by `MAX_DP_NAMES` | :white_check_mark: PASSED |
| **10. Security Vulnerability** | All 1.0.2zt CVEs (`CVE-2026-107493`, `CVE-2026-107496`) + `CVE-2026-121482` hardening mitigated; cumulative 42 official CVEs protected | :white_check_mark: PASSED |
| **11. Maintainability** | Canonical `ALSYUNDAWY-CVE-` markers; synchronized documentation (`DOCNOTE.md`, `CHANGELOG.md`, `README.md`, `NEWS`, `CHANGES`) | :white_check_mark: PASSED |
| **12. Scalability** | Per-certificate relative CRLDP count bounded at 16; shared `X509 *` immutable during concurrent CRL verification | :white_check_mark: PASSED |
| **13. Readability** | Adheres strictly to OpenSSL K&R C89 conventions; descriptive variable names and explanatory comments | :white_check_mark: PASSED |
| **14. Portability / ABI Compliance** | Strict ABI/API parity with upstream OpenSSL 1.0.2; zero struct offset shifts or exported symbol disruptions | :white_check_mark: PASSED |

---

## Executing the Cryptographic Test Suite

To verify that all cryptographic transformations, cipher suites, and protocol state engines pass cleanly without regressions:

```bash
make test
```

Verification includes:

- `dtlstest` & `bad_dtls_test` (DTLS record layer & epoch processing).
- `ectest` & `constant_time_test` (EC group order validation `CVE-2026-107496` & constant-time math).
- `verify_extra_test` & `v3nametest` (X.509 certificate validation, PEM stack preservation `CVE-2026-107493`, & relative CRLDP bounds `CVE-2026-121482`).
- `clienthellotest` & `ssltest` (TLS protocol state machine).
- Full cryptographic cipher and digest vectors (AES, SHA, RSA, ECDSA).

---

## Repository Architecture

```text
openssl-1.0.2/
├── .github/
│   ├── dependabot.yml                     # Automated GitHub Actions dependency version tracking
│   └── workflows/
│       ├── c-cpp.yml                      # Dual Clang & GCC CI matrix build & test runner
│       ├── codeql.yml                     # GitHub CodeQL static analysis security scan
│       ├── devskim.yml                    # Microsoft DevSkim security linter
│       ├── megalinter.yml                 # Multi-linter repository audit
│       └── super-linter.yml               # Super-Linter validation runner
├── crypto/                                # Core cryptographic primitives & engines
│   ├── asn1/                              # ASN.1 DER parser & encoder (Hardened)
│   ├── bio/                               # I/O abstraction filters (Hardened)
│   ├── cms/                               # Cryptographic Message Syntax (Hardened)
│   ├── ec/                                # Elliptic Curve primitives (Hardened CVE-2026-54872, CVE-2026-107496)
│   ├── opensslv.h                         # Canonical version identifier header (1.0.2zt)
│   ├── pem/                               # PEM parsing & stack handling (Hardened CVE-2026-107493)
│   ├── pkcs7/                             # PKCS#7 signature & encryption (Hardened)
│   ├── pkcs12/                            # PKCS#12 personal information exchange (Hardened)
│   ├── x509/                              # X.509 verification & CRLDP matching (Hardened CVE-2026-121482)
│   └── x509v3/                            # X.509v3 extension handling (Hardened CVE-2026-35189)
├── ssl/                                   # SSLv3, TLS, and DTLS implementations
│   ├── d1_both.c                          # DTLS handshake retransmissions (Hardened CVE-2026-84782)
│   ├── d1_lib.c                           # DTLS timeout & event loop (Hardened CVE-2026-84782)
│   ├── d1_pkt.c                           # DTLS packet processing & record buffering (Hardened)
│   └── ssl_lib.c                          # Core TLS session & context management
├── apps/                                  # CLI tools & hardened CA helper (CA.sh)
├── asset/                                 # Repository branding, 1.0.2zt flyer, and media assets
├── shlib/                                 # Hardened platform shared-library builders (*.sh)
├── test/                                  # Test suites, S/MIME fixtures, and regression harnesses
├── tools/                                 # Compiler wrappers (POSIX-safe c89.sh)
├── util/                                  # Hardened build & runtime wrappers (shlib_wrap.sh, etc.)
├── CHANGELOG.md                           # Detailed semantic changelog and CVE release breakdown
├── CHANGES                                # Legacy upstream chronological change notes
├── DOCNOTE.md                             # In-depth technical patch specifications & architecture
├── NEWS                                   # Brief overview of security updates per release
├── README.md                              # Comprehensive project documentation
├── SECURITY.md                            # Vulnerability disclosure policy and supported releases
├── openssl-1.0.2zt-final-code-review.md   # Production Code Review & Audit Report
├── patch.sh                               # Unified standalone idempotent patching wrapper
├── patch-openssl-1.0.2zl-to-1.0.2zt.sh    # Dedicated 1.0.2zl -> 1.0.2zt enterprise patch engine
├── patch-openssl-1.0.2u-to-1.0.2zt.sh     # Dedicated 1.0.2u -> 1.0.2zt community patch engine
├── patch-openssl-1.0.2zl-to-1.0.2zs.sh    # Dedicated 1.0.2zl -> 1.0.2zs legacy patch engine
├── patch-openssl-1.0.2u-to-1.0.2zs.sh     # Dedicated 1.0.2u -> 1.0.2zs legacy patch engine
├── patch-openssl-1.0.2u-to-1.0.2zr.sh     # Dedicated 1.0.2u -> 1.0.2zr legacy patch engine
└── Configure / config                     # Build configuration engines
```

---

## Manual Verification & Audit Checklist

To independently verify all security markers, structural guards, and shell scripts:

```bash
# 1. Verify all ALSYUNDAWY security markers in C sources (Expected: >= 30)
grep -r "ALSYUNDAWY-CVE-" crypto/ ssl/

# 2. Verify CMS memory cleanup hardening markers
grep -r "ALSYUNDAWY-HARDENING" crypto/cms

# 3. Check runtime version text
grep -n "OPENSSL_VERSION_TEXT" crypto/opensslv.h

# 4. Verify PKCS7 safe cleanup loop (no unchecked BIO_free_all)
awk '/int PKCS7_verify\(/ {infunc=1} infunc {print NR ":" $0} /^}/ && infunc {infunc=0}' \
  crypto/pkcs7/pk7_smime.c | grep -E 'BIO_free_all\(p7bio\)|while \(p7bio != NULL && p7bio != indata\)'

# 5. Verify all 42 genuine shell scripts (excluding util/bat.sh Perl script)
find . -name '*.sh' -not -path './.git/*' -not -path './util/bat.sh' -exec shellcheck --norc {} +
```

---

## Contributing

Contributions focusing on backporting verified security fixes or enhancing build resilience are welcome:

1. Fork this repository and create your feature branch:

   ```bash
   git checkout -b fix/security-mitigation
   ```

2. Adhere strictly to **ANSI C89 / C90** syntax (all variable declarations at block beginning; no C99 inline variable declarations).
3. Ensure no memory leaks or double frees are introduced.
4. Verify that `make test` passes 100% cleanly.
5. Submit a descriptive Pull Request detailing the relevant CVE identifier and test verification results.

---

## Maintainer & Contact

<p align="center">
  <a href="https://www.alsyundawy.com">
    <img src="asset/banner.png" alt="Alsyundawy IT Solution Banner">
  </a>
</p>

### Harry Dertin Sutisna Alsyundawy (@alsyundawy)

- 🌐 Website: [https://www.alsyundawy.com](https://www.alsyundawy.com)
- 💻 GitHub: [@alsyundawy](https://github.com/alsyundawy)
- 🐦 Twitter / X: [@alsyundawy](https://x.com/alsyundawy)
- 🏢 Organization: [WWW.ALSYUNDAWY.NET](https://www.alsyundawy.net)
- 📍 Location: DKI Jakarta, Indonesia

---

## Support & Donation

If this hardened repository helps safeguard your systems, legacy equipment, or infrastructure, your financial support is deeply appreciated:

- **PayPal**: [`https://www.paypal.me/alsyundawy`](https://www.paypal.me/alsyundawy)

### 🇮🇩 QRIS (Quick Response Code Indonesian Standard)

Scan the QRIS barcode below using any Indonesian mobile banking application (BCA, Mandiri, BRI, BNI, BSI, CIMB Niaga, Permata) or e-wallet (GoPay, OVO, DANA, LinkAja, ShopeePay):

<p align="center">
  <img src="https://github.com/user-attachments/assets/a0126f28-6dde-43da-ba14-d7c9a27de0df" alt="QRIS Donation Barcode - ALSYUNDAWY" width="320">
</p>

- **Merchant / Account Name**: **ALSYUNDAWY IT SOLUTION**
- **NMID**: **`ID1020021153676`**
- **Direct Barcode Asset Link**: [`https://github.com/user-attachments/assets/a0126f28-6dde-43da-ba14-d7c9a27de0df`](https://github.com/user-attachments/assets/a0126f28-6dde-43da-ba14-d7c9a27de0df)
- **WhatsApp Confirmation**: [`+62 856-8515-212`](https://wa.me/628568515212)

---

## License

This distribution is covered under the **dual OpenSSL and SSLeay licenses** — see the [`LICENSE`](LICENSE) file for complete details.

Copyright (c) 1998-2026 **The OpenSSL Project**. All rights reserved.
Copyright (c) 1995-1998 **Eric A. Young, Tim J. Hudson**. All rights reserved.
Security Hardening and Defensive Patches (c) 2024-2026 **Harry Dertin Sutisna Alsyundawy (alsyundawy)**.

![Alt](https://repobeats.axiom.co/api/embed/75c94e83220b44df08a86f6dab16eb33d11cfab8.svg "Repobeats analytics image")
