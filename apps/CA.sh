#!/bin/sh
#
# CA - wrapper around ca to make it easier to use ... basically ca requires
#      some setup stuff to be done before you can use it and this makes
#      things easier between now and when Eric is convinced to fix it :-)
#
# CA -newca ... will setup the right stuff
# CA -newreq ... will generate a certificate request
# CA -sign ... will sign the generated request and output
#
# At the end of that grab newreq.pem and newcert.pem (one has the key
# and the other the certificate) and cat them together and that is what
# you want/need ... I'll make even this a little cleaner later.
#
#
# 12-Jan-96 tjh    Added more things ... including CA -signcert which
#                  converts a certificate to a request and then signs it.
# 10-Jan-96 eay    Fixed a few more bugs and added the SSLEAY_CONFIG
#                  environment variable so this can be driven from
#                  a script.
# 25-Jul-96 eay    Cleaned up filenames some more.
# 11-Jun-96 eay    Fixed a few filename missmatches.
# 03-May-96 eay    Modified to use 'ssleay cmd' instead of 'cmd'.
# 18-Apr-96 tjh    Original hacking
#
# Tim Hudson
# tjh@cryptsoft.com
#

# default openssl.cnf file has setup as per the following
# demoCA ... where everything is stored
cp_pem() {
	infile="$1"
	outfile="$2"
	bound="$3"
	flag=0
	while IFS= read -r line; do
		if [ "$flag" -eq 1 ]; then
			printf '%s\n' "$line" >>"$outfile"
			if printf '%s\n' "$line" | grep -q "^-----END.*$bound" 2>/dev/null; then
				break
			fi
		fi

		if printf '%s\n' "$line" | grep -q "^-----BEGIN.*$bound" 2>/dev/null; then
			printf '%s\n' "$line" >"$outfile"
			flag=1
		fi
	done <"$infile"
}

usage() {
	echo "usage: $0 -newcert|-newreq|-newreq-nodes|-newca|-sign|-verify" >&2
}

TMP_SIGNCERT=""
trap 'rm -f -- "${TMP_SIGNCERT:-}"' EXIT INT TERM

if [ -z "${OPENSSL:-}" ]; then OPENSSL=openssl; fi

if [ -z "${DAYS:-}" ]; then DAYS="-days 365"; fi # 1 year
CADAYS="-days 1095"                              # 3 years
SSLEAY_CONFIG="${SSLEAY_CONFIG:-}"
EXTRA_CFG=""
if [ -n "$SSLEAY_CONFIG" ]; then
	# Extract config file path safely if user supplied "-config /path/to/cnf"
	case "$SSLEAY_CONFIG" in
	-config\ *) EXTRA_CFG="${SSLEAY_CONFIG#-config }" ;;
	esac
fi

run_req() {
	if [ -n "$EXTRA_CFG" ]; then
		"$OPENSSL" req -config "$EXTRA_CFG" "$@"
	else
		"$OPENSSL" req "$@"
	fi
}

run_ca() {
	if [ -n "$EXTRA_CFG" ]; then
		"$OPENSSL" ca -config "$EXTRA_CFG" "$@"
	else
		"$OPENSSL" ca "$@"
	fi
}

DAY_COUNT="${DAYS#-days }"
case "$DAY_COUNT" in
'' | *[!0-9]*) DAY_COUNT=365 ;;
esac

if [ -z "${CATOP:-}" ]; then CATOP=./demoCA; fi
CAKEY=./cakey.pem
CAREQ=./careq.pem
CACERT=./cacert.pem

RET=0

if [ $# -eq 0 ]; then
	usage
	exit 1
fi

while [ $# -gt 0 ]; do
	case "$1" in
	-\? | -h | -help | --help)
		usage
		exit 0
		;;
	-newcert)
		# create a certificate
		run_req -new -x509 -keyout newkey.pem -out newcert.pem -days "$DAY_COUNT"
		RET=$?
		echo "Certificate is in newcert.pem, private key is in newkey.pem"
		;;
	-newreq)
		# create a certificate request
		run_req -new -keyout newkey.pem -out newreq.pem -days "$DAY_COUNT"
		RET=$?
		echo "Request is in newreq.pem, private key is in newkey.pem"
		;;
	-newreq-nodes)
		# create a certificate request
		run_req -new -nodes -keyout newreq.pem -out newreq.pem -days "$DAY_COUNT"
		RET=$?
		echo "Request (and private key) is in newreq.pem"
		;;
	-newca)
		# if explicitly asked for or it doesn't exist then setup the directory
		# structure that Eric likes to manage things
		NEW="1"
		if [ -n "$NEW" ] || [ ! -f "${CATOP}/serial" ]; then
			# create the directory hierarchy
			mkdir -p "${CATOP}"
			mkdir -p "${CATOP}/certs"
			mkdir -p "${CATOP}/crl"
			mkdir -p "${CATOP}/newcerts"
			mkdir -p "${CATOP}/private"
			chmod 700 "${CATOP}/private" 2>/dev/null || true
			touch "${CATOP}/index.txt"
		fi
		if [ ! -f "${CATOP}/private/$CAKEY" ]; then
			echo "CA certificate filename (or enter to create)"
			IFS= read -r FILE

			# ask user for existing CA certificate
			if [ -n "$FILE" ]; then
				cp_pem "$FILE" "${CATOP}/private/$CAKEY" PRIVATE
				cp_pem "$FILE" "${CATOP}/$CACERT" CERTIFICATE
				RET=$?
				if [ ! -f "${CATOP}/serial" ]; then
					"$OPENSSL" x509 -in "${CATOP}/$CACERT" -noout -next_serial \
						-out "${CATOP}/serial"
				fi
			else
				echo "Making CA certificate ..."
				run_req -new -keyout "${CATOP}/private/$CAKEY" \
					-out "${CATOP}/$CAREQ"
				run_ca -create_serial -out "${CATOP}/$CACERT" -days "${CADAYS#-days }" -batch \
					-keyfile "${CATOP}/private/$CAKEY" -selfsign \
					-extensions v3_ca \
					-infiles "${CATOP}/$CAREQ"
				RET=$?
			fi
		fi
		;;
	-xsign)
		run_ca -policy policy_anything -infiles newreq.pem
		RET=$?
		;;
	-pkcs12)
		if [ -z "${2:-}" ]; then
			CNAME="My Certificate"
		else
			CNAME="$2"
		fi
		"$OPENSSL" pkcs12 -in newcert.pem -inkey newreq.pem -certfile "${CATOP}/$CACERT" \
			-out newcert.p12 -export -name "$CNAME"
		RET=$?
		exit "$RET"
		;;
	-sign | -signreq)
		run_ca -policy policy_anything -out newcert.pem -infiles newreq.pem
		RET=$?
		if [ "$RET" -eq 0 ] && [ -f newcert.pem ]; then
			cat newcert.pem
			echo "Signed certificate is in newcert.pem"
		fi
		;;
	-signCA)
		run_ca -policy policy_anything -out newcert.pem -extensions v3_ca -infiles newreq.pem
		RET=$?
		echo "Signed CA certificate is in newcert.pem"
		;;
	-signcert)
		echo "Cert passphrase will be requested twice - bug?"
		TMP_SIGNCERT="$(mktemp "${TMPDIR:-/tmp}/CA-signcert.XXXXXX")" || exit 1
		"$OPENSSL" x509 -x509toreq -in newreq.pem -signkey newreq.pem -out "$TMP_SIGNCERT"
		run_ca -policy policy_anything -out newcert.pem -infiles "$TMP_SIGNCERT"
		RET=$?
		rm -f -- "$TMP_SIGNCERT"
		TMP_SIGNCERT=""
		if [ "$RET" -eq 0 ] && [ -f newcert.pem ]; then
			cat newcert.pem
			echo "Signed certificate is in newcert.pem"
		fi
		;;
	-verify)
		shift
		if [ -z "${1:-}" ]; then
			"$OPENSSL" verify -CAfile "$CATOP/$CACERT" newcert.pem
			RET=$?
		else
			for j in "$@"; do
				if ! "$OPENSSL" verify -CAfile "$CATOP/$CACERT" "$j"; then
					RET=1
				fi
			done
		fi
		exit "$RET"
		;;
	*)
		echo "Unknown arg $1" >&2
		usage
		exit 1
		;;
	esac
	shift
done
exit "$RET"
