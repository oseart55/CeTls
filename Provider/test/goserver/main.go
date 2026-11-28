// goserver: an HTTPS file server on Go's TLS stack, for run.sh. Go's TLS 1.3
// server sends its session tickets in the same flight as its Finished, and it
// offers the X25519MLKEM768 hybrid key exchange, like many real servers.
//   goserver <dir with chain.crt, leaf.key and files> <port> [12]
package main

import (
	"crypto/tls"
	"net/http"
	"os"
)

func main() {
	dir := os.Args[1]
	cert, err := tls.LoadX509KeyPair(dir+"/chain.crt", dir+"/leaf.key")
	if err != nil { panic(err) }
	cfg := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS10}
	if len(os.Args) > 3 && os.Args[3] == "12" { cfg.MaxVersion = tls.VersionTLS12 }
	srv := &http.Server{Addr: "127.0.0.1:" + os.Args[2], Handler: http.FileServer(http.Dir(dir)), TLSConfig: cfg}
	panic(srv.ListenAndServeTLS("", ""))
}
