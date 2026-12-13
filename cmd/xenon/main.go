// Command xenon serves the xenon vulnerability simulation app.
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"flag"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/adcaudill/xenon"
)

func main() {
	addr := flag.String("addr", ":5000", "HTTP listen address")
	tlsAddr := flag.String("tls-addr", "", "HTTPS listen address, using a generated self-signed certificate (e.g. :5443)")
	maxSleep := flag.Duration("max-sleep", 10*time.Second, "cap on simulated sleep payloads")
	sessionRequests := flag.Int("session-requests", 0, "end each session after this many members-area requests (0: never)")
	proxy := flag.Bool("proxy", true, "simulate an open proxy and Host routing server-wide, from canned pages (scenarios open-proxy, host-routing)")
	flag.Parse()

	h := xenon.New(xenon.Options{MaxSleep: *maxSleep, SessionRequests: *sessionRequests, Proxy: *proxy})
	servers := []*http.Server{{Addr: *addr, Handler: h, ReadHeaderTimeout: 10 * time.Second}}
	if *tlsAddr != "" {
		cert, err := selfSigned()
		if err != nil {
			log.Fatalf("generating certificate: %v", err)
		}
		servers = append(servers, &http.Server{
			Addr: *tlsAddr, Handler: h, ReadHeaderTimeout: 10 * time.Second,
			TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12},
		})
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	errc := make(chan error, len(servers))
	for _, s := range servers {
		go func(s *http.Server) {
			log.Printf("xenon listening on %s (tls=%v)", s.Addr, s.TLSConfig != nil)
			var err error
			if s.TLSConfig != nil {
				err = s.ListenAndServeTLS("", "")
			} else {
				// The request smuggling scenario needs the raw bytes: plain HTTP only.
				var l net.Listener
				if l, err = net.Listen("tcp", s.Addr); err == nil {
					err = s.Serve(xenon.DesyncListener(l, 10*time.Second))
				}
			}
			if !errors.Is(err, http.ErrServerClosed) {
				errc <- err
			}
		}(s)
	}

	select {
	case err := <-errc:
		log.Print(err)
	case <-ctx.Done():
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, s := range servers {
		_ = s.Shutdown(shutdown)
	}
}

func selfSigned() (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "xenon.local"},
		DNSNames:     []string{"localhost", "xenon.local"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}
