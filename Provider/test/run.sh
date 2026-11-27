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
python3 -c "
import random; random.seed(5)
open('big.txt','w').write(''.join('line %06d %s\n'%(i,'x'*random.randint(0,120)) for i in range(6000)))"

fails=0
run() {  # name, server options, seed, read size, pad the request to 16 KB?
  openssl s_server -accept 4434 -cert leaf.crt -key leaf.key -cert_chain ca.crt -WWW -quiet $2 >/dev/null 2>&1 &
  sp=$!; sleep 0.6
  out=$(PAD=$5 TOKENBUF=$6 timeout 60 ./client localhost 4434 /big.txt $3 $4 got.bin 2>&1 || true)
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
run "TLS 1.2"                ""                                     11 1
run "TLS 1.2"                ""                                     12 7
run "TLS 1.2"                ""                                     13 16500
run "TLS 1.2 token buffers" ""                                     24 900   1 1
run "TLS 1.2 ChaCha20"       "-cipher ECDHE-RSA-CHACHA20-POLY1305"  14 300   1
run "TLS 1.2 AES256-GCM"     "-cipher ECDHE-RSA-AES256-GCM-SHA384"  15 900   1
run "TLS 1.2 ECDHE CBC"      "-cipher ECDHE-RSA-AES128-SHA"         16 450   1
run "TLS 1.2 static RSA"     "-cipher AES256-SHA256"                17 700   1
run "TLS 1.1"                "-tls1_1 -cipher DEFAULT:@SECLEVEL=0"  19 333   1
run "TLS 1.0"                "-tls1 -cipher DEFAULT:@SECLEVEL=0"    20 1000  1
run "TLS 1.0 static RSA"     "-tls1 -cipher AES128-SHA:@SECLEVEL=0" 21 5     1
run "TLS 1.3 only (refuse)"  "-tls1_3"                              22 1500
run "ECDSA only (refuse)"    "-cipher ECDHE-ECDSA-AES128-GCM-SHA256" 23 1500
rm -rf "$T"
[ $fails -eq 0 ] && echo "all passed" || { echo "$fails FAILED"; exit 1; }
