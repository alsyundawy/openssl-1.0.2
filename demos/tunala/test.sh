#!/bin/sh

HTTP="localhost:8080"
CLIENT_PORT="9020"
SERVER_PORT="9021"
CLIENT_PID=""
SERVER_PID=""

stop_tunala_pids() {
	if [ -n "${CLIENT_PID:-}" ]; then
		kill "$CLIENT_PID" 2>/dev/null || true
		wait "$CLIENT_PID" 2>/dev/null || true
		CLIENT_PID=""
	fi
	if [ -n "${SERVER_PID:-}" ]; then
		kill "$SERVER_PID" 2>/dev/null || true
		wait "$SERVER_PID" 2>/dev/null || true
		SERVER_PID=""
	fi
}

sub_test() {
	trap 'stop_tunala_pids' EXIT INT TERM
	echo "STARTING - $VER_A $VER_B $CIPHER"
	./tunala -listen "localhost:$CLIENT_PORT" -proxy "localhost:$SERVER_PORT" \
		-cacert CA.pem -cert A-client.pem -server 0 \
		-dh_special standard -v_peer -v_strict \
		"$VER_A" "$VER_B" -cipher "$CIPHER" 1>tc1.txt 2>tc2.txt &
	CLIENT_PID=$!
	./tunala -listen "localhost:$SERVER_PORT" -proxy "$HTTP" \
		-cacert CA.pem -cert A-server.pem -server 1 \
		-dh_special standard -v_peer -v_strict \
		"$VER_A" "$VER_B" -cipher "$CIPHER" 1>ts1.txt 2>ts2.txt &
	SERVER_PID=$!
	# Wait for the servers to be listening before starting the wget test
	DONE="no"
	wait_count=0
	while [ "$DONE" != "yes" ]; do
		L1="$(netstat -a | grep -E 'LISTEN[	 ]*$' | grep -E ":${CLIENT_PORT}([[:space:]]|$)" || true)"
		L2="$(netstat -a | grep -E 'LISTEN[	 ]*$' | grep -E ":${SERVER_PORT}([[:space:]]|$)" || true)"
		if [ -n "$L1" ] || [ -n "$L2" ]; then
			DONE="yes"
		else
			wait_count=$((wait_count + 1))
			if [ "$wait_count" -ge 30 ]; then
				echo "FAIL - timeout waiting for tunala ports ($CLIENT_PORT/$SERVER_PORT)" >&2
				stop_tunala_pids
				exit 1
			fi
			sleep 1
		fi
	done
	HTML="$(wget -O - -T 1 "http://localhost:$CLIENT_PORT" 2>/dev/null | grep "<HTML>" || true)"
	if [ -n "$HTML" ]; then
		echo "OK - $CIPHER ($VER_A $VER_B)"
	else
		echo "FAIL - $CIPHER ($VER_A $VER_B)"
		stop_tunala_pids
		exit 1
	fi
	stop_tunala_pids
	# Wait cleanly for ports to settle without busy-spinning CPU
	DONE="yes"
	wait_count=0
	while [ "$DONE" != "no" ]; do
		L1="$(netstat -a | grep -E 'LISTEN[	 ]*$' | grep -E ":${CLIENT_PORT}([[:space:]]|$)" || true)"
		L2="$(netstat -a | grep -E 'LISTEN[	 ]*$' | grep -E ":${SERVER_PORT}([[:space:]]|$)" || true)"
		if [ -n "$L1" ] || [ -n "$L2" ]; then
			wait_count=$((wait_count + 1))
			if [ "$wait_count" -ge 30 ]; then
				break
			fi
			sleep 1
		else
			DONE="no"
		fi
	done
	exit 0
}

run_test() {
	(sub_test 1>/dev/null) || exit 1
}

run_ssl_test() {
	echo ""
	echo "Starting all $PRETTY tests"
	if [ "$PRETTY" != "SSLv2" ]; then
		if [ "$PRETTY" != "SSLv3" ]; then
			export VER_A="-no_ssl2"
			export VER_B="-no_ssl3"
			export OSSL="-tls1"
		else
			export VER_A="-no_ssl2"
			export VER_B="-no_tls1"
			export OSSL="-ssl3"
		fi
	else
		export VER_A="-no_ssl3"
		export VER_B="-no_tls1"
		export OSSL="-ssl2"
	fi
	LIST="$(../../apps/openssl ciphers "$OSSL" | sed -e 's/:/ /g')"
	for i in $LIST; do
		DSS="$(echo "$i" | grep "DSS" || true)"
		if [ -n "$DSS" ]; then
			echo "---- skipping $i (no DSA cert/keys) ----"
		else
			export CIPHER="$i"
			run_test
			echo "SUCCESS: $i"
		fi
	done
}

# Welcome the user
echo "Tests will assume an http server running at $HTTP"

# TLSv1 test
export PRETTY="TLSv1"
run_ssl_test

# SSLv3 test
export PRETTY="SSLv3"
run_ssl_test

# SSLv2 test
export PRETTY="SSLv2"
run_ssl_test
