// Line-reversing TLS 1.3 echo server on Go's crypto/tls — the same stack
// Prometheus terminates with, which makes it the honest interop target
// for the pinned-key mode. Serves one connection per accept, forever.
//
// With -closewrite it answers one line, then closes its own direction
// with CloseWrite, which sends a close_notify and keeps reading (RFC 9846
// §6.1). It logs every line it reads after that and how the client
// ended: "peer close_notify" when a close_notify arrived, which Go's Read
// reports as io.EOF, and the error otherwise. e2e.sh's go-half-close test
// reads those lines.
//
// With -unparsed it serves the certificates of -cert as their bytes,
// which Go does not parse, so it can present one that a client's decoder
// refuses. It logs how each handshake ends: "handshake ok", or the error,
// such as the alert that the client sent. With -dial it is a client of
// the server at that address instead, which presents -cert's bytes the
// same way, trusts the roots of -ca, makes one connection and logs how
// it ends. openssl-api.sh reads those lines.
package main

import (
	"bufio"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"flag"
	"log"
	"net"
	"os"
)

func reverse(s string) string {
	b := []byte(s)
	for i, j := 0, len(b)-1; i < j; i, j = i+1, j-1 {
		b[i], b[j] = b[j], b[i]
	}
	return string(b)
}

// Echoes every line until the client closes.
func echo(c net.Conn) {
	defer c.Close()
	sc := bufio.NewScanner(c)
	for sc.Scan() {
		if _, err := c.Write([]byte(reverse(sc.Text()) + "\n")); err != nil {
			return
		}
	}
}

// Echoes one line, sends close_notify with CloseWrite and logs what the
// client sends after it.
func closeWrite(c *tls.Conn) {
	defer c.Close()
	sc := bufio.NewScanner(c)
	if !sc.Scan() {
		return
	}
	if _, err := c.Write([]byte(reverse(sc.Text()) + "\n")); err != nil {
		return
	}
	if err := c.CloseWrite(); err != nil {
		log.Printf("closewrite: %v", err)
		return
	}
	for sc.Scan() {
		log.Printf("read after close_notify: %s", sc.Text())
	}
	if err := sc.Err(); err != nil {
		log.Printf("peer ended without close_notify: %v", err)
		return
	}
	log.Printf("peer close_notify")
}

// The certificates of the PEM file at certPath as their bytes, beside
// the PKCS #8 key at keyPath, with no certificate parsed.
func unparsedPair(certPath, keyPath string) (*tls.Certificate, error) {
	text, err := os.ReadFile(certPath)
	if err != nil {
		return nil, err
	}
	pair := &tls.Certificate{}
	for block, rest := pem.Decode(text); block != nil; block, rest = pem.Decode(rest) {
		pair.Certificate = append(pair.Certificate, block.Bytes)
	}
	keyText, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, err
	}
	keyBlock, _ := pem.Decode(keyText)
	if keyBlock == nil {
		return nil, os.ErrInvalid
	}
	key, err := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
	if err != nil {
		return nil, err
	}
	pair.PrivateKey = key.(crypto.Signer)
	return pair, nil
}

// Logs how the handshake ends, then echoes what follows. Go's server
// ends its handshake before it reads a client's alert that follows the
// client's Finished, so the first read reports that alert.
func logHandshake(c *tls.Conn) {
	defer c.Close()
	if err := c.Handshake(); err != nil {
		log.Printf("handshake: %v", err)
		return
	}
	if _, err := c.Read(make([]byte, 1)); err != nil {
		log.Printf("handshake: %v", err)
		return
	}
	log.Printf("handshake ok")
}

// Connects to the server at addr as localhost, presents pair and logs how
// the connection ends.
func dial(addr string, pair *tls.Certificate, rootsPath string) {
	text, err := os.ReadFile(rootsPath)
	if err != nil {
		log.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(text) {
		log.Fatalf("no root in %s", rootsPath)
	}
	cfg := &tls.Config{
		MinVersion: tls.VersionTLS13,
		ServerName: "localhost",
		RootCAs:    roots,
		// Go parses no certificate that this callback gives it.
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			return pair, nil
		},
	}
	c, err := tls.Dial("tcp", addr, cfg)
	if err != nil {
		log.Printf("handshake: %v", err)
		return
	}
	logHandshake(c)
}

func main() {
	cert := flag.String("cert", "", "PEM certificate")
	key := flag.String("key", "", "PEM key")
	addr := flag.String("addr", "127.0.0.1:14434", "listen address")
	groups := flag.String("groups", "", `"x25519mlkem768" accepts only that group; empty keeps Go's defaults`)
	halfClose := flag.Bool("closewrite", false, "answer one line, then close this side's direction and log what follows")
	unparsed := flag.Bool("unparsed", false, "serve -cert's bytes unparsed and log how each handshake ends")
	dialAddr := flag.String("dial", "", "connect to this address as a client that presents -cert's bytes unparsed")
	roots := flag.String("ca", "", "PEM roots that a -dial client trusts")
	flag.Parse()

	if *dialAddr != "" {
		pair, err := unparsedPair(*cert, *key)
		if err != nil {
			log.Fatal(err)
		}
		dial(*dialAddr, pair, *roots)
		return
	}

	cfg := &tls.Config{MinVersion: tls.VersionTLS13}
	if *unparsed {
		pair, err := unparsedPair(*cert, *key)
		if err != nil {
			log.Fatal(err)
		}
		// GetCertificate hands Go the pair as it is: Go parses no
		// certificate it gets this way.
		cfg.GetCertificate = func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return pair, nil }
	} else {
		pair, err := tls.LoadX509KeyPair(*cert, *key)
		if err != nil {
			log.Fatal(err)
		}
		cfg.Certificates = []tls.Certificate{pair}
	}
	switch *groups {
	case "":
	case "x25519mlkem768":
		cfg.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
	default:
		log.Fatalf("unknown -groups value %q", *groups)
	}
	ln, err := tls.Listen("tcp", *addr, cfg)
	if err != nil {
		log.Fatal(err)
	}
	// Report what the kernel actually bound, so a caller passing
	// port 0 can discover it. e2e.sh reads this line.
	log.Printf("listening on %s", ln.Addr().String())
	for {
		c, err := ln.Accept()
		if err != nil {
			// A test server should die loudly, not spin on a dead listener.
			log.Fatal(err)
		}
		if *unparsed {
			go logHandshake(c.(*tls.Conn))
		} else if *halfClose {
			go closeWrite(c.(*tls.Conn))
		} else {
			go echo(c)
		}
	}
}
