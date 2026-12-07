#!/usr/bin/env bash
# pqc-scan.sh : read-only post-quantum readiness scan for macOS and Linux
# Part of cyber-alchemist-toolkit, released with Tipton on Security.
# License: MIT. No warranty. Scan only systems you own or are authorized to test.
#
# What it does (nothing is changed on any system):
#   1. Checks whether this machine's OpenSSL and OpenSSH can do post-quantum key exchange.
#   2. Inventories local SSH server key exchange settings and host keys.
#   3. Parses certificates in the folders you name (and the macOS System keychain).
#   4. Probes the TLS and SSH endpoints you list for hybrid post-quantum key exchange
#      (X25519MLKEM768 for TLS, mlkem768x25519-sha256 / sntrup761x25519-sha512 for SSH).
#   5. Checks each TLS certificate chain for a CA key on ECDSA P-256. Chrome 164 and later
#      blocks those chains from March 15, 2027 (added in v1.1, December 2026).
#
# Usage:
#   ./pqc-scan.sh [-t targets.txt] [-c /path/to/certs]... [-o output_dir]
#
# targets.txt, one per line (# comments allowed):
#   www.example.com            (TLS, port 443)
#   mail.example.com:993       (TLS, custom port)
#   ssh://bastion.example.com  (SSH, port 22)
#   ssh://10.0.0.5:2222        (SSH, custom port)
#
# Output: a CSV of findings plus a short summary on screen.
# Priority values:
#   ACT   classical-only key exchange on a live service (harvest-now, decrypt-later exposure),
#         keys/signatures that are already weak today (RSA < 2048, SHA-1, MD5),
#         or a TLS chain that runs through an ECDSA P-256 CA (Chrome distrust, March 15, 2027)
#   PLAN  classical certificate keys and signatures (RSA, ECDSA, Ed25519) that need a
#         post-quantum replacement on your roadmap
#   OK    post-quantum or hybrid already in place
#   INFO  context about tooling or configuration
#
# Works with the bash 3.2 that ships on macOS. Needs OpenSSL 3.5 or later to test
# TLS hybrid key exchange; set OPENSSL=/path/to/openssl to choose a specific binary.

set -u
LC_ALL=C
export LC_ALL

TARGETS=""
CERT_DIRS=""
OUTDIR="."
TIMEOUT_SECS=10

usage() { sed -n '2,32p' "$0" | sed 's/^# \{0,1\}//'; exit "${1:-0}"; }

while getopts ":t:c:o:h" opt; do
  case "$opt" in
    t) TARGETS="$OPTARG" ;;
    c) CERT_DIRS="$CERT_DIRS
$OPTARG" ;;
    o) OUTDIR="$OPTARG" ;;
    h) usage 0 ;;
    \?) echo "Unknown option -$OPTARG" >&2; usage 1 ;;
    :) echo "Option -$OPTARG needs a value" >&2; usage 1 ;;
  esac
done

mkdir -p "$OUTDIR" || { echo "Cannot create $OUTDIR" >&2; exit 1; }
HOSTNAME_SHORT=$(hostname 2>/dev/null | cut -d. -f1)
STAMP=$(date +%Y%m%d-%H%M%S)
CSV="$OUTDIR/pqc-findings-${HOSTNAME_SHORT:-host}-$STAMP.csv"
WORK=$(mktemp -d 2>/dev/null || mktemp -d -t pqcscan)
trap 'rm -rf "$WORK"' EXIT

echo "scan_time,scanner_host,category,target,item,algorithm,detail,priority,finding" > "$CSV"
N_ACT=0; N_PLAN=0; N_OK=0; N_INFO=0

csvq() { printf '"%s"' "$(printf '%s' "$1" | sed 's/"/""/g' | tr '\n\r' '  ')"; }

add() { # category target item algorithm detail priority finding
  printf '%s,%s,%s,%s,%s,%s,%s,%s,%s\n' \
    "$(csvq "$STAMP")" "$(csvq "${HOSTNAME_SHORT:-host}")" "$(csvq "$1")" "$(csvq "$2")" \
    "$(csvq "$3")" "$(csvq "$4")" "$(csvq "$5")" "$(csvq "$6")" "$(csvq "$7")" >> "$CSV"
  case "$6" in
    ACT) N_ACT=$((N_ACT+1)) ;; PLAN) N_PLAN=$((N_PLAN+1)) ;;
    OK) N_OK=$((N_OK+1)) ;; *) N_INFO=$((N_INFO+1)) ;;
  esac
}

# Portable timeout (macOS has no coreutils timeout): perl ships on macOS and most Linux.
run_to() { perl -e 'alarm shift @ARGV; exec @ARGV or exit 127' "$TIMEOUT_SECS" "$@"; }

# ---------------------------------------------------------------- 1. local tooling
pick_openssl() {
  if [ -n "${OPENSSL:-}" ]; then echo "$OPENSSL"; return; fi
  for c in openssl /opt/homebrew/opt/openssl@3/bin/openssl /usr/local/opt/openssl@3/bin/openssl \
           /opt/homebrew/bin/openssl /usr/local/bin/openssl /usr/bin/openssl; do
    p=$(command -v "$c" 2>/dev/null) || continue
    if "$p" list -kem-algorithms 2>/dev/null | grep -qi 'ML-KEM'; then echo "$p"; return; fi
  done
  command -v openssl 2>/dev/null
}

OSSL=$(pick_openssl)
OSSL_PQ=0
if [ -n "$OSSL" ]; then
  OVER=$("$OSSL" version 2>/dev/null)
  if "$OSSL" list -kem-algorithms 2>/dev/null | grep -qi 'ML-KEM'; then
    OSSL_PQ=1
    add tooling localhost openssl "$OVER" "$OSSL" INFO "This OpenSSL supports ML-KEM and can test TLS hybrid key exchange."
  else
    add tooling localhost openssl "$OVER" "$OSSL" INFO "This OpenSSL cannot test post-quantum TLS. Install OpenSSL 3.5+ (macOS: brew install openssl@3) and rerun, or set OPENSSL=."
  fi
else
  add tooling localhost openssl none "" INFO "OpenSSL not found; certificate and TLS checks will be skipped."
fi

SSH_PQ=""
if command -v ssh >/dev/null 2>&1; then
  SVER=$(ssh -V 2>&1)
  KEX=$(ssh -Q kex 2>/dev/null)
  echo "$KEX" | grep -q '^mlkem768x25519-sha256$' && SSH_PQ="mlkem768x25519-sha256"
  if [ -z "$SSH_PQ" ]; then
    echo "$KEX" | grep -q '^sntrup761x25519-sha512' && SSH_PQ=$(echo "$KEX" | grep '^sntrup761x25519-sha512' | head -1)
  fi
  if [ -n "$SSH_PQ" ]; then
    add tooling localhost ssh-client "$SVER" "best PQ kex: $SSH_PQ" OK "This SSH client supports post-quantum hybrid key exchange."
  else
    add tooling localhost ssh-client "$SVER" "no PQ kex" ACT "This SSH client has no post-quantum key exchange. Upgrade to OpenSSH 9.9+ (10.0+ uses ML-KEM by default)."
  fi
fi

# ---------------------------------------------------------------- 2. local SSH server
if [ -d /etc/ssh ]; then
  SSHD_KEX=""
  if command -v sshd >/dev/null 2>&1 && [ "$(id -u)" = "0" ]; then
    SSHD_KEX=$(sshd -T 2>/dev/null | awk '$1=="kexalgorithms"{print $2}')
  fi
  if [ -z "$SSHD_KEX" ] && [ -r /etc/ssh/sshd_config ]; then
    SSHD_KEX=$(grep -iE '^[[:space:]]*KexAlgorithms' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null \
               | head -1 | awk '{print $NF}')
    [ -z "$SSHD_KEX" ] && SSHD_KEX="(not set; OpenSSH default for the installed version)"
  fi
  if [ -n "$SSHD_KEX" ]; then
    if echo "$SSHD_KEX" | grep -qE 'mlkem768x25519|sntrup761x25519'; then
      add ssh-server localhost KexAlgorithms "$SSHD_KEX" "" OK "sshd offers post-quantum hybrid key exchange."
    elif echo "$SSHD_KEX" | grep -q 'not set'; then
      add ssh-server localhost KexAlgorithms "default" "$SSHD_KEX" INFO "Run as root (sudo) for the effective list, or probe this host as an ssh:// target."
    else
      add ssh-server localhost KexAlgorithms "$SSHD_KEX" "" ACT "sshd is pinned to classical-only key exchange. Add mlkem768x25519-sha256 (OpenSSH 9.9+) at the front of KexAlgorithms."
    fi
  fi
  for pub in /etc/ssh/ssh_host_*_key.pub; do
    [ -r "$pub" ] || continue
    FP=$(ssh-keygen -lf "$pub" 2>/dev/null) || continue
    BITS=$(echo "$FP" | awk '{print $1}')
    TYPE=$(echo "$FP" | awk '{print $NF}' | tr -d '()')
    case "$TYPE" in
      RSA) if [ "$BITS" -lt 2048 ]; then P=ACT; F="RSA host key under 2048 bits is weak today."
           else P=PLAN; F="Classical host key (signature). Rotate to a PQ or hybrid host key when your OpenSSH supports one."; fi ;;
      DSA) P=ACT; F="DSA host key is deprecated; remove it." ;;
      *)   P=PLAN; F="Classical host key (signature). Note: the Dec 2026 NSA checklist flags curves below P-384 and Ed25519." ;;
    esac
    add ssh-hostkey localhost "$(basename "$pub")" "$TYPE-$BITS" "" "$P" "$F"
  done
fi

# ---------------------------------------------------------------- 3. certificates
classify_cert() { # $1 = PEM file holding exactly one cert, $2 = source label
  TXT=$("$OSSL" x509 -in "$1" -noout -text 2>/dev/null) || {
    add certificate "$2" parse "" "" INFO "Could not parse. If this is a post-quantum certificate, rerun with OpenSSL 3.5+."; return; }
  SUBJ=$("$OSSL" x509 -in "$1" -noout -subject 2>/dev/null | sed 's/^subject= *//')
  END=$("$OSSL" x509 -in "$1" -noout -enddate 2>/dev/null | sed 's/^notAfter=//')
  PKA=$(echo "$TXT" | awk -F': ' '/Public Key Algorithm:/{print $2; exit}')
  SIG=$(echo "$TXT" | awk -F': ' '/Signature Algorithm:/{print $2; exit}')
  BITS=$(echo "$TXT" | sed -n 's/.*Public-Key: (\([0-9]*\) bit).*/\1/p' | head -1)
  CURVE=$(echo "$TXT" | awk -F': ' '/NIST CURVE:/{print $2; exit}')
  [ -z "$CURVE" ] && CURVE=$(echo "$TXT" | awk -F': ' '/ASN1 OID:/{print $2; exit}')
  ALG="$PKA${BITS:+ $BITS}${CURVE:+ $CURVE}"
  ISCA=0; echo "$TXT" | grep -q 'CA:TRUE' && ISCA=1
  P=PLAN; F="Classical certificate key. Needs a post-quantum (ML-DSA) or composite replacement on the roadmap."
  case "$PKA" in
    *ML-DSA*|*SLH-DSA*|*mldsa*|*slhdsa*|*MLDSA*) P=OK; F="Post-quantum signature key." ;;
    rsaEncryption|*RSA*)
      if [ -n "$BITS" ] && [ "$BITS" -lt 2048 ]; then P=ACT; F="RSA key under 2048 bits is weak today."; fi ;;
    id-ecPublicKey|*EC*)
      case "$CURVE" in
        *P-256*|*prime256v1*|*secp256r1*)
          if [ "$ISCA" = "1" ]; then
            F="CA key on ECDSA P-256. If this CA is publicly trusted, Chrome 164+ blocks every chain through it from March 15, 2027. If it is a private CA, plan a move to P-384 or RSA-3072+."
          else
            F="ECDSA P-256 key. Chrome asks site operators to move server keys off P-256, and the Dec 2026 NSA checklist flags curves below P-384; prioritize replacement."
          fi ;;
      esac ;;
    ED25519|*25519*|ED448) F="EdDSA key. The Dec 2026 NSA checklist flags Ed25519; prioritize replacement." ;;
  esac
  case "$SIG" in
    *sha1*|*SHA1*|*md5*|*MD5*) P=ACT; F="Signed with SHA-1 or MD5, which is weak today. Reissue. $F" ;;
  esac
  add certificate "$2" "$SUBJ" "$ALG" "sig=$SIG; expires=$END" "$P" "$F"
}

cert_is_p256() { # $1 = PEM file holding one cert; prints 1 if its public key is ECDSA P-256
  "$OSSL" x509 -in "$1" -noout -text 2>/dev/null | grep -qE 'NIST CURVE: P-256|ASN1 OID: (prime256v1|secp256r1)' && echo 1 || echo 0
}
cert_cn() { "$OSSL" x509 -in "$1" -noout -subject 2>/dev/null | sed 's/^subject= *//; s/.*CN *= *//; s/,.*//'; }

check_chain() { # $1 = file with the chain the server sent (leaf first), $2 = target label
  rm -f "$WORK"/ch_*.pem
  awk -v d="$WORK" '/-----BEGIN CERTIFICATE-----/{n++; f=sprintf("%s/ch_%02d.pem",d,n)} n{print > f} /-----END CERTIFICATE-----/{close(f)}' "$1"
  BAD=""; N=0; LAST=""
  for c in "$WORK"/ch_*.pem; do
    [ -f "$c" ] || continue
    N=$((N+1)); LAST="$c"
    [ "$N" = "1" ] && continue                      # leaf key is not part of the Chrome rule
    [ "$(cert_is_p256 "$c")" = "1" ] && BAD="${BAD:+$BAD; }$(cert_cn "$c")"
  done
  [ "$N" -ge 1 ] || return
  # The root is usually not sent. Follow the top certificate's AIA "CA Issuers" link one level up.
  NOTE="served chain"
  if [ -n "$LAST" ] && command -v curl >/dev/null 2>&1; then
    SUBJ_L=$("$OSSL" x509 -in "$LAST" -noout -subject 2>/dev/null | sed 's/^subject= *//')
    ISS_L=$("$OSSL" x509 -in "$LAST" -noout -issuer 2>/dev/null | sed 's/^issuer= *//')
    if [ "$SUBJ_L" != "$ISS_L" ]; then
      URI=$("$OSSL" x509 -in "$LAST" -noout -ext authorityInfoAccess 2>/dev/null | sed -n 's/.*CA Issuers - URI:\(http[^ ]*\).*/\1/p' | head -1)
      if [ -n "$URI" ] && run_to curl -fsS --max-time "$TIMEOUT_SECS" -o "$WORK/issuer.bin" "$URI" 2>/dev/null; then
        if "$OSSL" x509 -inform DER -in "$WORK/issuer.bin" -out "$WORK/issuer.pem" 2>/dev/null || "$OSSL" x509 -in "$WORK/issuer.bin" -out "$WORK/issuer.pem" 2>/dev/null; then
          NOTE="served chain plus the issuer fetched from AIA"
          [ "$(cert_is_p256 "$WORK/issuer.pem")" = "1" ] && BAD="${BAD:+$BAD; }$(cert_cn "$WORK/issuer.pem")"
        fi
      fi
    fi
  fi
  if [ -n "$BAD" ]; then
    add tls-chain "$2" "CA key check" "ECDSA P-256 CA" "$BAD" ACT "Chain runs through a CA with an ECDSA P-256 key. Chrome 164+ shows a full-page warning for this chain from March 15, 2027, whenever the certificate was issued. Ask your CA or hosting provider for a P-384 or RSA chain now."
  else
    add tls-chain "$2" "CA key check" "no P-256 CA key" "checked: $NOTE" OK "No ECDSA P-256 CA key found in this chain."
  fi
}

split_and_classify() { # $1 = file that may hold a bundle, $2 = label
  rm -f "$WORK"/c_*.pem
  awk -v d="$WORK" '/-----BEGIN CERTIFICATE-----/{n++; f=sprintf("%s/c_%04d.pem",d,n)} n{print > f} /-----END CERTIFICATE-----/{close(f)}' "$1"
  if ls "$WORK"/c_*.pem >/dev/null 2>&1; then
    for c in "$WORK"/c_*.pem; do classify_cert "$c" "$2"; done
  else
    # maybe DER
    if "$OSSL" x509 -inform DER -in "$1" -out "$WORK/der.pem" 2>/dev/null; then classify_cert "$WORK/der.pem" "$2"; fi
  fi
}

if [ -n "$OSSL" ]; then
  echo "$CERT_DIRS" | while IFS= read -r d; do
    [ -n "$d" ] || continue
    [ -d "$d" ] || { add certificate "$d" path "" "" INFO "Folder not found."; continue; }
    find "$d" -type f \( -name '*.pem' -o -name '*.crt' -o -name '*.cer' -o -name '*.der' \) 2>/dev/null | head -2000 |
    while IFS= read -r f; do split_and_classify "$f" "$f"; done
  done
  # Counters inside the pipeline subshell are lost; recount from the CSV at the end.
  if [ "$(uname -s)" = "Darwin" ] && command -v security >/dev/null 2>&1; then
    security find-certificate -a -p /Library/Keychains/System.keychain > "$WORK/syskc.pem" 2>/dev/null
    [ -s "$WORK/syskc.pem" ] && split_and_classify "$WORK/syskc.pem" "macOS System keychain"
  fi
fi

# ---------------------------------------------------------------- 4. remote targets
probe_tls() { # host port
  H="$1"; PT="$2"; T="$H:$PT"
  OUT=$(echo | run_to "$OSSL" s_client -connect "$T" -servername "$H" -showcerts 2>&1)
  if ! echo "$OUT" | grep -q 'BEGIN CERTIFICATE\|Cipher is\|Protocol'; then
    add tls "$T" connect "" "" INFO "No TLS handshake (unreachable, filtered or not TLS)."; return
  fi
  PROTO=$(echo "$OUT" | sed -n 's/^ *Protocol *: *//p; s/^Protocol version: //p' | head -1)
  GRP=$(echo "$OUT" | sed -n 's/^Negotiated TLS1.3 group: //p; s/^Peer Temp Key: //p; s/^Server Temp Key: //p' \
        | grep -v '<NULL>' | head -1 | cut -d, -f1)
  echo "$OUT" | awk '/-----BEGIN CERTIFICATE-----/,/-----END CERTIFICATE-----/' > "$WORK/chain.pem"
  awk '/-----BEGIN CERTIFICATE-----/{n++} n==1{print} /-----END CERTIFICATE-----/{if(n==1) exit}' "$WORK/chain.pem" > "$WORK/leaf.pem"
  [ -s "$WORK/leaf.pem" ] && classify_cert "$WORK/leaf.pem" "$T (leaf)"
  [ -s "$WORK/chain.pem" ] && check_chain "$WORK/chain.pem" "$T"
  if [ "$OSSL_PQ" = "1" ]; then
    PQOUT=$(echo | run_to "$OSSL" s_client -connect "$T" -servername "$H" -groups X25519MLKEM768 -tls1_3 2>&1)
    if echo "$PQOUT" | grep -q '^Negotiated TLS1.3 group: X25519MLKEM768'; then
      add tls "$T" key-exchange "X25519MLKEM768" "protocol=$PROTO; default group=$GRP" OK "Server negotiates hybrid post-quantum key exchange."
    else
      add tls "$T" key-exchange "${GRP:-classical}" "protocol=$PROTO" ACT "Server does not accept X25519MLKEM768. Traffic recorded today is exposed to harvest-now, decrypt-later."
    fi
  else
    add tls "$T" key-exchange "${GRP:-unknown}" "protocol=$PROTO" INFO "Hybrid PQ support not tested: local OpenSSL lacks ML-KEM."
  fi
}

probe_ssh() { # host port
  H="$1"; PT="$2"; T="ssh://$H:$PT"
  command -v ssh >/dev/null 2>&1 || { add ssh "$T" client "" "" INFO "No ssh client on this machine."; return; }
  # No authentication is attempted: BatchMode plus an unused user and 'none' auth.
  SOPTS="-vv -o BatchMode=yes -o ConnectTimeout=$TIMEOUT_SECS -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o PreferredAuthentications=none -o LogLevel=DEBUG2 -p $PT"
  OUT=$(run_to ssh $SOPTS "pqc-probe@$H" true 2>&1)
  NEG=$(echo "$OUT" | sed -n 's/.*kex: algorithm: //p' | head -1)
  HK=$(echo "$OUT" | sed -n 's/.*kex: host key algorithm: //p' | head -1)
  if [ -z "$NEG" ]; then add ssh "$T" connect "" "" INFO "No SSH key exchange (unreachable or filtered)."; return; fi
  case "$NEG" in
    mlkem768x25519*|sntrup761x25519*)
      add ssh "$T" key-exchange "$NEG" "host key=$HK" OK "Server negotiates post-quantum hybrid key exchange." ;;
    *)
      if [ -n "$SSH_PQ" ]; then
        add ssh "$T" key-exchange "$NEG" "host key=$HK" ACT "Server negotiated classical key exchange even though this client offers PQ. Upgrade the server to OpenSSH 9.9+ or enable mlkem768x25519-sha256."
      else
        add ssh "$T" key-exchange "$NEG" "host key=$HK" INFO "Classical kex negotiated; this client cannot offer PQ, so server support is unknown."
      fi ;;
  esac
}

if [ -n "$TARGETS" ]; then
  [ -r "$TARGETS" ] || { echo "Cannot read $TARGETS" >&2; exit 1; }
  grep -vE '^[[:space:]]*(#|$)' "$TARGETS" | tr -d '\r' | while IFS= read -r line; do
    line=$(echo "$line" | tr -d '[:space:]')
    case "$line" in
      ssh://*) hp=${line#ssh://}; h=${hp%%:*}; p=${hp#*:}; [ "$p" = "$hp" ] && p=22; probe_ssh "$h" "$p" ;;
      *) h=${line%%:*}; p=${line#*:}; [ "$p" = "$line" ] && p=443; [ -n "$OSSL" ] && probe_tls "$h" "$p" ;;
    esac
  done
fi

# ---------------------------------------------------------------- summary
count() { awk -F'","' -v p="$1" 'NR>1 && $8==p{n++} END{print n+0}' "$CSV"; }
echo
echo "Post-quantum readiness scan complete."
echo "  ACT  : $(count ACT)   (fix first: classical-only key exchange, weak keys or hashes, P-256 CA chains)"
echo "  PLAN : $(count PLAN)   (classical certificates and signatures to replace on a roadmap)"
echo "  OK   : $(count OK)"
echo "  INFO : $(count INFO)"
echo "Findings: $CSV"
