#!/bin/sh
#
# Very simple script to detect and convert files that we want to re-encode to UTF8

git ls-tree -r --name-only HEAD |
	while IFS= read -r F; do
		charset="$(file -bi "$F" 2>/dev/null | sed -e 's|.*charset=||')"
		if [ -z "$charset" ] || echo "$charset" | grep -q '^cannot open\|invalid option'; then
			charset="$(file -bI "$F" 2>/dev/null | sed -e 's|.*charset=||')"
		fi
		if [ "$charset" != "utf-8" ] && [ "$charset" != "binary" ] && [ "$charset" != "us-ascii" ]; then
			if iconv -f ISO-8859-1 -t UTF-8 <"$F" >"$F.utf8"; then
				if cmp -s "$F" "$F.utf8"; then
					rm -f -- "$F.utf8"
				else
					echo "$F"
					mv -- "$F" "$F.iso-8859-1"
					mv -- "$F.utf8" "$F"
				fi
			else
				rm -f -- "$F.utf8"
			fi
		fi
	done
