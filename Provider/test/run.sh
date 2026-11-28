#!/bin/sh
# run.sh - tests cetls.c on Linux against a local OpenSSL server: every protocol and
# cipher family the provider offers, reading the socket in pieces from 1 byte up
# to 16 KB, and a 437 KB download checked byte for byte. Needs gcc and openssl.
#   sh Provider/test/run.sh        (from the repository root)
set -e
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
W=$ROOT/third_party/wolfssl
T=$(mktemp -d)
cd "$T"

# wolfSSL with the provider's settings, minus the Windows CE parts, plus a seed source
python3 - "$ROOT/Provider/user_settings.h" > user_settings.h <<'PY'
import sys
s = open(sys.argv[1]).read()
a = s.index('#ifndef _WIN32_WCE'); b = s.index('#endif', a) + 6; s = s[:a] + s[b:]
a = s.index('#define _WINSOCKAPI_'); b = s.index('#undef _WINSOCKAPI_') + 19; s = s[:a] + s[b:]
s = s.replace('#define XVSNPRINTF _vsnprintf', '').replace('#define WOLFSSL_NO_ATOMICS', '')
s += '\nextern int host_seed(unsigned char*, unsigned int);\n#define CUSTOM_RAND_GENERATE_SEED host_seed\n'
print(s)
PY
grep -o 'third_party\\wolfssl\\[^"]*\.c' "$ROOT/Provider/CeTlsProvider.vcproj" | tr '\\' '/' | sort -u > src.txt
for f in $(cat src.txt); do gcc -c -O1 -w -DWOLFSSL_USER_SETTINGS -I. -I"$W" -o "$(basename "$f" .c).o" "$ROOT/$f" & done; wait
gcc -O1 -w -DCETLS_HOST_TEST -DWOLFSSL_USER_SETTINGS -DUNICODE -I"$ROOT/Provider/test" -I. -I"$W" -o client \
    "$ROOT/Provider/test/client.c" "$ROOT/Provider/test/seed.c" "$ROOT/Provider/cetls.c" *.o -lpthread -lm

# a CA, a leaf signed by it, and a 437 KB file to serve
openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.crt -days 2 -subj "/CN=Test CA" 2>/dev/null
openssl req -newkey rsa:2048 -nodes -keyout leaf.key -out leaf.csr -subj "/CN=localhost" 2>/dev/null
openssl x509 -req -in leaf.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out leaf.crt -days 2 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout ec.key -out ec.csr -subj "/CN=localhost" 2>/dev/null
openssl x509 -req -in ec.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out ec.crt -days 2 2>/dev/null
python3 -c "
import random; random.seed(5)
open('big.txt','w').write(''.join('line %06d %s\n'%(i,'x'*random.randint(0,120)) for i in range(6000)))"

fails=0
run() {  # name, server options, seed, read size, pad to 16 KB?, token buffers?, resume?, server cert
  cert=${8:-leaf}
  openssl s_server -accept 4434 -cert $cert.crt -key $cert.key -cert_chain ca.crt -WWW -quiet $2 >/dev/null 2>&1 &
  sp=$!; sleep 0.6
  out=$(PAD=$5 TOKENBUF=$6 RESUME=$7 STRICT=1 timeout 60 ./client localhost 4434 /big.txt $3 $4 got.bin 2>&1 || true)
  [ "$7" = 1 ] && { echo "$out" | grep -q "^cetls: localhost: .*resumed" || { echo "  (not resumed)"; fails=$((fails+1)); }; }
  [ -f leaf.der ] && { openssl x509 -inform der -in leaf.der -noout -text | grep -q rsaEncryption || { echo "  (not the RSA certificate)"; fails=$((fails+1)); }; rm -f leaf.der; }
  kill $sp 2>/dev/null; wait $sp 2>/dev/null || true
  hs=$(echo "$out" | sed -n 's/^cetls: localhost: \([^(]*\).*/\1/p' | head -1)
  body=$(python3 -c "
import sys
try: d=open('got.bin','rb').read()
except OSError: print('-'); sys.exit()
i=d.find(b'\r\n\r\n'); print('MATCHES' if d[i+4:]==open('big.txt','rb').read() else 'DIFFERS')")
  printf "%-24s read %-6s %-38s %s\n" "$1" "$4" "${hs:--}" "$body"
  case "$1" in *refuse*) [ "$body" = "-" ] || fails=$((fails+1));; *) [ "$body" = "MATCHES" ] || fails=$((fails+1));; esac
  rm -f got.bin
}
run "TLS 1.2"                "-tls1_2"                                     11 1
run "TLS 1.2"                "-tls1_2"                                     12 7
run "TLS 1.2"                "-tls1_2"                                     13 16500
run "TLS 1.2 token buffers" "-tls1_2"                                     24 900   1 1
run "TLS 1.2 ChaCha20"       "-tls1_2 -cipher ECDHE-RSA-CHACHA20-POLY1305"  14 300   1
run "TLS 1.2 AES256-GCM"     "-tls1_2 -cipher ECDHE-RSA-AES256-GCM-SHA384"  15 900   1
run "TLS 1.2 ECDHE CBC"      "-tls1_2 -cipher ECDHE-RSA-AES128-SHA"      16 450   1
run "TLS 1.2 static RSA"     "-tls1_2 -cipher AES256-SHA256"           17 700   1
run "TLS 1.1"                "-tls1_1 -cipher DEFAULT:@SECLEVEL=0"  19 333   1
run "TLS 1.0"                "-tls1 -cipher DEFAULT:@SECLEVEL=0"    20 1000  1
run "TLS 1.0 static RSA"     "-tls1 -cipher AES128-SHA:@SECLEVEL=0" 21 5     1
run "TLS 1.3"                ""                                     22 1500
run "TLS 1.3 only"           "-tls1_3"                              25 3
run "TLS 1.3 ChaCha20"       "-tls1_3 -ciphersuites TLS_CHACHA20_POLY1305_SHA256" 26 800 1
run "TLS 1.3 AES256"         "-tls1_3 -ciphersuites TLS_AES_256_GCM_SHA384" 27 16500
run "TLS 1.3 RSA+ECDSA certs" "-tls1_3 -dcert ec.crt -dkey ec.key"  28 900
run "TLS 1.3 P-256 only"     "-tls1_3 -groups P-256"                29 900
run "TLS 1.3 resumed"        ""                                     30 700   "" "" 1
run "TLS 1.2 resumed"        "-tls1_2"                              31 700   "" "" 1
run "TLS 1.2 ticket off"     "-tls1_2 -no_ticket"                   32 700   "" "" 1
# Go's server sends tickets with its Finished; CE's WinINet drops the handshake's
# EXTRA (IGNORE_EXTRA), and mishandles empty DecryptMessage results (STRICT).
if command -v go >/dev/null 2>&1 && (cd "$ROOT/Provider/test/goserver" && go build -o "$T/goserver" . 2>/dev/null); then
  cat leaf.crt ca.crt > chain.crt
  gorun() {  # name, seed, read size, ignore extra?, TLS 1.2 only?
    ./goserver . 4435 $5 >/dev/null 2>&1 &
    sp=$!; sleep 0.8
    out=$(IGNORE_EXTRA=$4 STRICT=1 timeout 60 ./client localhost 4435 /big.txt $2 $3 got.bin 2>&1 || true)
    kill $sp 2>/dev/null; wait $sp 2>/dev/null || true
    hs=$(echo "$out" | sed -n 's/^cetls: localhost: \([^(]*\).*/\1/p' | head -1)
    body=$(python3 -c "
import sys
try: d=open('got.bin','rb').read()
except OSError: print('-'); sys.exit()
i=d.find(b'\r\n\r\n'); print('MATCHES' if d[i+4:]==open('big.txt','rb').read() else 'DIFFERS')")
    printf "%-24s read %-6s %-38s %s\n" "$1" "$3" "${hs:--}" "$body"
    [ "$body" = "MATCHES" ] || { echo "$out" | tail -3; fails=$((fails+1)); }
    rm -f got.bin leaf.der
  }
  gorun "Go TLS 1.3"                 40 1500
  gorun "Go TLS 1.3"                 41 7
  gorun "Go TLS 1.3, WinINet-like"   42 1      1
  gorun "Go TLS 1.3, WinINet-like"   43 5      1
  gorun "Go TLS 1.3, WinINet-like"   44 37     1
  gorun "Go TLS 1.3, WinINet-like"   45 700    1
  gorun "Go TLS 1.3, WinINet-like"   46 16500  1
  gorun "Go TLS 1.2, WinINet-like"   47 300    1  12
else
  echo "(no Go: skipping the Go server cases)"
fi
export CETLS_NoTls13=1
run "TLS 1.3 off (NoTls13)"  ""                                     33 900
echo "$out" | grep -q "^cetls: localhost: TLSv1.2" || { echo "  (NoTls13 didn't keep it to TLS 1.2)"; fails=$((fails+1)); }
unset CETLS_NoTls13
export CETLS_NoResume=1
run "no resumption (NoResume)" ""                                   34 900  "" "" 2
echo "$out" | grep -q "resumed" && { echo "  (NoResume still resumed)"; fails=$((fails+1)); }
unset CETLS_NoResume
run "ECDSA only (refuse)"    ""                                     23 1500  "" "" "" ec
rm -rf "$T"
[ $fails -eq 0 ] && echo "all passed" || { echo "$fails FAILED"; exit 1; }
