#!/bin/sh

echo "Generating x86 assember"
echo "Bignum"
(
	cd crypto/bn/asm || exit 1
	perl x86.pl cpp >bn86unix.cpp
)
(
	cd crypto/bn/asm || exit 1
	perl x86.pl win32 >bn-win32.asm
)

echo "DES"
(
	cd crypto/des/asm || exit 1
	perl des-586.pl cpp >dx86unix.cpp
)
(
	cd crypto/des/asm || exit 1
	perl des-586.pl win32 >d-win32.asm
)

echo "crypt(3)"
(
	cd crypto/des/asm || exit 1
	perl crypt586.pl cpp >yx86unix.cpp
)
(
	cd crypto/des/asm || exit 1
	perl crypt586.pl win32 >y-win32.asm
)

echo "Blowfish"
(
	cd crypto/bf/asm || exit 1
	perl bf-586.pl cpp >bx86unix.cpp
)
(
	cd crypto/bf/asm || exit 1
	perl bf-586.pl win32 >b-win32.asm
)

echo "CAST5"
(
	cd crypto/cast/asm || exit 1
	perl cast-586.pl cpp >cx86unix.cpp
)
(
	cd crypto/cast/asm || exit 1
	perl cast-586.pl win32 >c-win32.asm
)

echo "RC4"
(
	cd crypto/rc4/asm || exit 1
	perl rc4-586.pl cpp >rx86unix.cpp
)
(
	cd crypto/rc4/asm || exit 1
	perl rc4-586.pl win32 >r4-win32.asm
)

echo "MD5"
(
	cd crypto/md5/asm || exit 1
	perl md5-586.pl cpp >mx86unix.cpp
)
(
	cd crypto/md5/asm || exit 1
	perl md5-586.pl win32 >m5-win32.asm
)

echo "SHA1"
(
	cd crypto/sha/asm || exit 1
	perl sha1-586.pl cpp >sx86unix.cpp
)
(
	cd crypto/sha/asm || exit 1
	perl sha1-586.pl win32 >s1-win32.asm
)

echo "RIPEMD160"
(
	cd crypto/ripemd/asm || exit 1
	perl rmd-586.pl cpp >rm86unix.cpp
)
(
	cd crypto/ripemd/asm || exit 1
	perl rmd-586.pl win32 >rm-win32.asm
)

echo "RC5/32"
(
	cd crypto/rc5/asm || exit 1
	perl rc5-586.pl cpp >r586unix.cpp
)
(
	cd crypto/rc5/asm || exit 1
	perl rc5-586.pl win32 >r5-win32.asm
)
