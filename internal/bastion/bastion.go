// Copyright 2025 Google LLC. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Package bastion implements support for the https://c2sp.org/https-bastion protocol.
package bastion

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"sync"
	"time"

	"go.opentelemetry.io/otel/metric"
	"golang.org/x/mod/sumdb/note"
	"k8s.io/klog/v2"
)

type Config struct {
	Addr            string
	Prefix          string
	BastionKey      ed25519.PrivateKey
	WitnessVerifier note.Verifier
}

// Register connects to the bastion to receive checkpoints to be witnessed.
//
// If the connection to the bastion is broken for any reason, it will be retried.
// This function returns only once the provided context is done.
func Register(ctx context.Context, c Config, witnessHandler http.Handler) error {
	klog.Infof("My bastion backend ID: %064x", sha256.Sum256(c.BastionKey.Public().(ed25519.PublicKey)))

	return connectAndServe(ctx, c.Addr, witnessHandler, c.BastionKey)
}

var (
	counterBastionRegisterAttempt metric.Int64Counter
	counterBastionRegisterSuccess metric.Int64Counter
)

func init() {
		var err error
		counterBastionRegisterAttempt, err = meter.Int64Counter("bastion_register_attempt", metric.WithUnit("{call}"), metric.WithDescription("Number of attempts to register with bastion"))
		if err != nil {
			klog.Errorf("failed to create counter: %v", err)
		}
		counterBastionRegisterSuccess, err = meter.Int64Counter("bastion_register_success", metric.WithUnit("{call}"), metric.WithDescription("Number of successful registrations with bastion"))
		if err != nil {
			klog.Errorf("failed to create counter: %v", err)
		}
}

func connectAndServe(ctx context.Context, host string, handler http.Handler, key ed25519.PrivateKey) error {
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for {
		counterBastionRegisterAttempt.Add(ctx, 1, metric.WithAttributes(bastionKey.String(host)))
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C: // Don't spam bastion in a tight loop in case of error below.
		}

		cert, err := selfSignedCertificate(key)
		if err != nil {
			return err
		}

		// Connect to the bastion and serve.
		// We do this in an inline func to make it easier to cancel contexts via defers.
		func() {
			klog.Infof("Connecting to bastion...")
			dctx, dCancel := context.WithTimeout(ctx, 10*time.Second)
			defer dCancel()

			conn, err := (&tls.Dialer{
				Config: &tls.Config{
					Certificates: []tls.Certificate{{
						Certificate: [][]byte{cert},
						PrivateKey:  key,
					}},
					MinVersion: tls.VersionTLS13,
					MaxVersion: tls.VersionTLS13,
					NextProtos: []string{"bastion/0"},
				},
			}).DialContext(dctx, "tcp", host)
			if err != nil {
				klog.Infof("Failed to connect to bastion: %v", err)
				return
			}

			klog.Infof("Connected to bastion. Serving connection...")
			counterBastionRegisterSuccess.Add(ctx, 1, metric.WithAttributes(bastionKey.String(host)))
			if err := serveBastionConn(ctx, conn, handler); err != nil {
				klog.Infof("Bastion connection closed with error: %v", err)
			}
		}()
	}
}

func serveBastionConn(ctx context.Context, conn net.Conn, handler http.Handler) error {
	defer func() { _ = conn.Close() }()

	var protocols http.Protocols
	protocols.SetUnencryptedHTTP2(true)

	ln := &singleConnListener{
		addr: conn.LocalAddr(),
		conn: conn,
		done: make(chan struct{}),
	}

	srv := &http.Server{
		Handler:      http.MaxBytesHandler(handler, 16*1024),
		BaseContext:  func(net.Listener) context.Context { return ctx },
		ReadTimeout:  5 * time.Second,
		WriteTimeout: 5 * time.Second,
		IdleTimeout:  300 * time.Second,
		Protocols:    &protocols,
		HTTP2: &http.HTTP2Config{
			SendPingTimeout: 10 * time.Second,
			PingTimeout:     15 * time.Second,
		},
		// Unblock ln.Accept once the single HTTP/2 connection finishes serving.
		ConnState: func(_ net.Conn, s http.ConnState) {
			if s == http.StateClosed {
				_ = ln.Close()
			}
		},
	}

	stop := context.AfterFunc(ctx, func() {
		_ = srv.Close()
	})
	defer stop()

	err := srv.Serve(ln)
	if errors.Is(err, http.ErrServerClosed) || errors.Is(err, net.ErrClosed) {
		return nil
	}
	return err
}

// singleConnListener adapts a single pre-dialed connection to http.Server.Serve
// (http.Server has no ServeConn method; see https://go.dev/issue/36673).
// Serve handles connections in goroutines and returns as soon as Accept errors,
// so subsequent Accept calls block until Close is called (via ConnState on
// http.StateClosed or srv.Close on context cancellation).
type singleConnListener struct {
	addr net.Addr
	conn net.Conn // accessed only from Serve's single Accept loop
	done chan struct{}
	once sync.Once
}

func (l *singleConnListener) Accept() (net.Conn, error) {
	select {
	case <-l.done:
		return nil, net.ErrClosed
	default:
	}
	if c := l.conn; c != nil {
		l.conn = nil
		// Hide the concrete *tls.Conn (and its ConnectionState method) behind
		// net.Conn: net/http only auto-routes ALPN "h2" to HTTP/2, drops
		// unknown ALPNs like "bastion/0" when TLSNextProto["bastion/0"] is nil,
		// and only enables prior-knowledge UnencryptedHTTP2 when TLS state is nil.
		return struct{ net.Conn }{c}, nil
	}
	<-l.done
	return nil, net.ErrClosed
}

func (l *singleConnListener) Close() error   { l.once.Do(func() { close(l.done) }); return nil }
func (l *singleConnListener) Addr() net.Addr { return l.addr }

func selfSignedCertificate(key ed25519.PrivateKey) ([]byte, error) {
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "Bastion backend"},
		NotBefore:    time.Now().Add(-1 * time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	cert, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		return nil, fmt.Errorf("failed to generate self-signed certificate: %v", err)
	}
	return cert, nil
}
