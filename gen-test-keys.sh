#!/usr/bin/env bash
# Generate throwaway test keypairs for the signature-verification tests.
#
# WHY: the unit/integration tests sign fixtures with PRIVATE keys. Those private
# keys are deliberately NOT shipped (they are test-only, and kept out of any
# distribution). Run this once after unpacking the project, then regenerate the
# signed fixtures. All keys here are DISPOSABLE and for local testing only —
# never reuse them for anything real.
#
# Usage:
#   ./gen-test-keys.sh                 # create tests/keys/*.pem
#   cargo +1.97.0 run --example mint_fixtures   # re-sign fixtures with the new keys
#   cargo +1.97.0 test --lib           # 40+ unit tests should pass
set -euo pipefail
cd "$(dirname "$0")"
KEYS=tests/keys
mkdir -p "$KEYS"

gen_ec() {  # $1 = basename
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 \
    -out "$KEYS/$1-private-pkcs8.pem" 2>/dev/null
  openssl pkey -in "$KEYS/$1-private-pkcs8.pem" -pubout \
    -out "$KEYS/$1-public.pem" 2>/dev/null
  echo "  generated $KEYS/$1-{private-pkcs8,public}.pem (EC P-256)"
}

gen_rsa() { # $1 = basename
  openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 \
    -out "$KEYS/$1-private-pkcs8.pem" 2>/dev/null
  openssl pkey -in "$KEYS/$1-private-pkcs8.pem" -pubout \
    -out "$KEYS/$1-public.pem" 2>/dev/null
  echo "  generated $KEYS/$1-{private-pkcs8,public}.pem (RSA 2048)"
}

gen_ec  trusted-ec
gen_ec  untrusted-ec
gen_rsa trusted-rsa

echo "Done. Next: cargo +1.97.0 run --example mint_fixtures  &&  cargo +1.97.0 test --lib"
