#!/bin/sh
set -e

set -- -DPIC -fpic -DTERMIOS -O2 -mips2 -DB_ENDIAN -fomit-frame-pointer -Wall -Iinclude

gcc -c -Icrypto "$@" -o crypto.o crypto/crypto.c
ld -shared -o libcrypto.so crypto.o
gcc -c -Issl "$@" -o ssl.o ssl/ssl.c
ld -shared -o libssl.so ssl.o
