#!/bin/sh
# SafeRun sandbox setup: a throwaway CA for the egress trap and a trust bundle.
# Usage: sh setup.sh DIR    (prints the bundle path)
set -e
DIR="$1"
mkdir -p "$DIR/ca"
cd "$DIR/ca"
openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.crt -days 2 \
  -subj "/CN=SafeRun sandbox CA" -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" >/dev/null 2>&1
openssl genrsa -out leaf.key 2048 >/dev/null 2>&1
SYSTEM=/etc/ssl/certs/ca-certificates.crt
[ -f "$SYSTEM" ] || SYSTEM=/etc/pki/tls/certs/ca-bundle.crt
{ [ -f "$SYSTEM" ] && cat "$SYSTEM"; cat ca.crt; } > bundle.crt
echo "$DIR/ca/bundle.crt"
