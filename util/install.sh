#!/bin/sh
#
# install - install a program, script, or datafile
# This comes from X11R5; it is not part of GNU.
#
# $XConsortium: install.sh,v 1.2 89/12/18 14:47:22 jim Exp $
#
# This script is compatible with the BSD install script, but was written
# from scratch.
#

# set DOITPROG to echo to test this script

doit="${DOITPROG:-}"

# put in absolute paths if you don't have them in your path; or use env. vars.

mvprog="${MVPROG:-mv}"
cpprog="${CPPROG:-cp}"
chmodprog="${CHMODPROG:-chmod}"
chownprog="${CHOWNPROG:-chown}"
chgrpprog="${CHGRPPROG:-chgrp}"
stripprog="${STRIPPROG:-strip}"
rmprog="${RMPROG:-rm}"

instcmd="$mvprog"
stripcmd=""
src=""
dst=""

do_run() {
	if [ -n "$doit" ]; then
		"$doit" "$@"
	else
		"$@"
	fi
}

while [ -n "${1:-}" ]; do
	case "$1" in
	-c)
		instcmd="$cpprog"
		shift
		continue
		;;

	-m)
		[ $# -ge 2 ] || {
			echo "install: -m requires an argument" >&2
			exit 1
		}
		chmodmode="$2"
		shift 2
		continue
		;;

	-o)
		[ $# -ge 2 ] || {
			echo "install: -o requires an argument" >&2
			exit 1
		}
		chownuser="$2"
		shift 2
		continue
		;;

	-g)
		[ $# -ge 2 ] || {
			echo "install: -g requires an argument" >&2
			exit 1
		}
		chgrpgroup="$2"
		shift 2
		continue
		;;

	-s)
		stripcmd="$stripprog"
		shift
		continue
		;;

	*)
		if [ -z "$src" ]; then
			src="$1"
		else
			dst="$1"
		fi
		shift
		continue
		;;
	esac
done

if [ -z "$src" ]; then
	echo "install:  no input file specified"
	exit 1
fi

if [ -z "$dst" ]; then
	echo "install:  no destination specified"
	exit 1
fi

# if destination is a directory, append the input filename; if your system
# does not like double slashes in filenames, you may need to add some logic

if [ -d "$dst" ]; then
	dst="$dst/$(basename -- "$src")"
fi

# get rid of the old one and mode the new one in

do_run "$rmprog" -f -- "$dst"
do_run "$instcmd" -- "$src" "$dst"

# and set any options; do chmod last to preserve setuid bits

if [ -n "${chownuser:-}" ]; then do_run "$chownprog" "$chownuser" -- "$dst"; fi
if [ -n "${chgrpgroup:-}" ]; then do_run "$chgrpprog" "$chgrpgroup" -- "$dst"; fi
if [ -n "$stripcmd" ]; then do_run "$stripcmd" -- "$dst"; fi
if [ -n "${chmodmode:-}" ]; then do_run "$chmodprog" "$chmodmode" -- "$dst"; fi

exit 0
