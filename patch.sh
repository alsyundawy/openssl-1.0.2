#!/usr/bin/env bash
#
# OpenSSL 1.0.2zt Unofficial Security Hardening Patchset Wrapper
# Intelligently detects vendor baseline (1.0.2zl enterprise or 1.0.2u public)
# and delegates to the appropriate modular patch engine.
# Maintains backward compatibility with existing automated CI/CD and deployment hooks.
#
# Author / Maintainer : alsyundawy (༺ Initial H ༻) <alsyundawy@gmail.com>
# Website             : https://www.alsyundawy.com
# GitHub              : https://github.com/alsyundawy
# Location            : DKI Jakarta, Indonesia
#

set -Eeuo pipefail
IFS=$'\n\t'

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"

die() {
	printf '[FAIL] %s\n' "$*" >&2
	exit 1
}

# Detect target OpenSSL source directory from optional positional CLI argument
TARGET_DIR=""
ARGS=("$@")
i=0
while [[ ${i} -lt ${#ARGS[@]} ]]; do
	arg="${ARGS[${i}]}"
	case "${arg}" in
	-r | --rollback)
		i=$((i + 2))
		continue
		;;
	-h | --help | -v | --version | -d | --dry-run | -b | --build | -t | --test)
		i=$((i + 1))
		continue
		;;
	--)
		i=$((i + 1))
		if [[ ${i} -lt ${#ARGS[@]} && -z ${TARGET_DIR} ]]; then
			TARGET_DIR="${ARGS[${i}]}"
		fi
		break
		;;
	-*)
		i=$((i + 1))
		continue
		;;
	*)
		if [[ -z ${TARGET_DIR} ]]; then
			TARGET_DIR="${arg}"
		fi
		i=$((i + 1))
		;;
	esac
done

[[ -n ${TARGET_DIR} ]] || TARGET_DIR="${PWD}"

# Detect source tree version from target crypto/opensslv.h if present
TARGET_SCRIPT=""
if [[ -f "${TARGET_DIR}/crypto/opensslv.h" ]]; then
	if grep -qE "OpenSSL 1\.0\.2(zl|zs|zt)" "${TARGET_DIR}/crypto/opensslv.h" 2>/dev/null; then
		if [[ -f "${SCRIPT_DIR}/patch-openssl-1.0.2zl-to-1.0.2zt.sh" ]]; then
			TARGET_SCRIPT="${SCRIPT_DIR}/patch-openssl-1.0.2zl-to-1.0.2zt.sh"
		else
			TARGET_SCRIPT="${SCRIPT_DIR}/patch-openssl-1.0.2u-to-1.0.2zt.sh"
		fi
	else
		TARGET_SCRIPT="${SCRIPT_DIR}/patch-openssl-1.0.2u-to-1.0.2zt.sh"
	fi
else
	TARGET_SCRIPT="${SCRIPT_DIR}/patch-openssl-1.0.2u-to-1.0.2zt.sh"
fi

[[ -f ${TARGET_SCRIPT} ]] || die "Patch script target tidak ditemukan: ${TARGET_SCRIPT}"

if [[ ! -x ${TARGET_SCRIPT} ]]; then
	chmod +x "${TARGET_SCRIPT}" 2>/dev/null || true
fi

exec "${TARGET_SCRIPT}" "$@"
