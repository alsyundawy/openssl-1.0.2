#!/bin/sh
#
# Re-order arguments so that -L comes first
#
set -eu

lopts=""
opts=""

quote_posix() {
	printf "'%s'" "$(printf '%s' "$1" | sed "s/'/'\\\\''/g")"
}

for arg in "$@"; do
	q="$(quote_posix "$arg")"
	case "$arg" in
	-L*) lopts="${lopts:+$lopts }$q" ;;
	*) opts="${opts:+$opts }$q" ;;
	esac
done

eval "set -- ${lopts} ${opts}"
exec c89 "$@"
