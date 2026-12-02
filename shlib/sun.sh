#!/bin/sh
set -e

set -- -DPIC -fpic -DTERMIO -O3 -DB_ENDIAN -fomit-frame-pointer -mv8 -Wall -Iinclude

gcc -c -Icrypto "$@" -o crypto.o crypto/crypto.c
ld -G -z text -o libcrypto.so crypto.o

gcc -c -Issl "$@" -o ssl.o ssl/ssl.c
ld -G -z text -o libssl.so ssl.o
