#!/bin/sh
#
# clean up the mess that NT makes of my source tree
#

if [ -f makefile ] && [ ! -f Makefile ]; then
	/bin/mv makefile Makefile
fi
chmod +x Configure util/*
echo cleaning
find . -name '*.$$$' -exec /bin/rm -f -- {} + 2>/dev/null >/dev/null
echo 'removing those damn ^M'
find . -type f ! -name '*.obj' ! -name '*.der' ! -name '*.gz' -exec perl -pi -e 's/\015//' {} +
make -f Makefile links
