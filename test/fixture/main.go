// Test-only service for two local TLS endpoints with different key exchanges.
package main

import (
	"crypto/tls"
	"log"
	"net"
	"time"
)

func serve(addr string, cert tls.Certificate, group tls.CurveID) {
	listener, err := tls.Listen("tcp", addr, &tls.Config{Certificates: []tls.Certificate{cert}, CurvePreferences: []tls.CurveID{group}, MinVersion: tls.VersionTLS13})
	if err != nil {
		log.Fatal(err)
	}
	for {
		conn, err := listener.Accept()
		if err != nil {
			log.Fatal(err)
		}
		go func(c net.Conn) {
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(5 * time.Second))
			_ = c.(*tls.Conn).Handshake()
		}(conn)
	}
}
func main() {
	cert, err := tls.LoadX509KeyPair("/fixture/tls.crt", "/fixture/tls.key")
	if err != nil {
		log.Fatal(err)
	}
	go serve(":9443", cert, tls.X25519MLKEM768)
	serve(":8443", cert, tls.X25519)
}
