#!/bin/sh
set -eu

major="0"
minor="9.7b"

slib=libssl
sh_slib="${slib}.so.${major}.${minor}"

clib=libcrypto
sh_clib="${clib}.so.${major}.${minor}"

# Reference flags: FLAGS="-O3 -DFILIO_H -fomit-frame-pointer -pthread" SHFLAGS="-DPIC -fPIC"

touch "$sh_clib" "$sh_slib"

allobjs=$(mktemp "${TMPDIR:-/tmp}/openssl-allobjs.XXXXXX")
objlist=$(mktemp "${TMPDIR:-/tmp}/openssl-objlist.XXXXXX")
trap 'rm -f -- "$allobjs" "$objlist"' EXIT INT TERM

find . -name '*.o' -print >"$allobjs"

link_shlib() {
	archive=$1
	soname=$2
	link_name=$3
	extra1=$4
	extra2=$5

	ar t "$archive" | awk '
		NR == FNR {
			n = split($0, parts, "/")
			base = parts[n]
			if (!(base in by_base)) {
				by_base[base] = $0
			} else {
				by_base[base] = by_base[base] "\n" $0
			}
			next
		}
		$0 in by_base {
			print by_base[$0]
		}
	' "$allobjs" - >"$objlist"

	set --
	while IFS= read -r obj; do
		if [ -n "$obj" ]; then
			set -- "$@" "$obj"
		fi
	done <"$objlist"

	if [ "$#" -eq 0 ]; then
		printf '%s: no matching object files found for %s\n' "$0" "$archive" >&2
		exit 1
	fi

	gcc -G -o "$soname" -h "$soname" "$@" "$extra1" "$extra2"
	rm -f -- "$link_name"
	ln -s "$soname" "$link_name"
}

echo "collecting all object files for ${clib}.so"
echo "linking ${clib}.so"
link_shlib libcrypto.a "$sh_clib" "${clib}.so" -lnsl -lsocket

echo "collecting all object files for ${slib}.so"
echo "linking ${slib}.so"
link_shlib libssl.a "$sh_slib" "${slib}.so" -L. -lcrypto

if [ -f libRSAglue.a ]; then
	mv libRSAglue.a libRSAglue.a.orig
fi
mv libcrypto.a libcrypto.a.orig
mv libssl.a libssl.a.orig
