#!/bin/sh
set -eu

printf '#define DATE      "%s"\n' "$(date)" >crypto/date.h

major="0"
minor="8.0"
slib=libssl
clib=libcrypto

cc_flags='-DTERMIO -g2 -ggdb -DL_ENDIAN -Wall -DREF_CHECK -DCRYPTO_MDEBUG'
set -- -DTERMIO -g2 -ggdb -DL_ENDIAN -Wall -DREF_CHECK -DCRYPTO_MDEBUG \
	-Iinclude -Icrypto -Issl -DPIC -fpic -DBN_ASM

echo "compiling bignum assembler"
as -o bn_asm.o crypto/bn/asm/sparc.s

echo "compiling ${clib}"
gcc -c "$@" -DCFLAGS="\"${cc_flags}\"" -o crypto.o crypto/crypto.c

echo "linking ${clib}.so"
gcc "$@" -shared -o "${clib}.so.${major}.${minor}" crypto.o bn_asm.o -lnsl -lsocket

echo "compiling ${slib}.so"
gcc -c "$@" -o ssl.o ssl/ssl.c

echo "building ${slib}.so"
gcc "$@" -shared -o "${slib}.so" ssl.o -L. -lcrypto
