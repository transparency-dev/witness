// Copyright 2026 Google LLC. All Rights Reserved.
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

package bastion

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"
)

func newTestServerCert(t *testing.T) tls.Certificate {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}
}

// dialBastionPair establishes a TLS 1.3 connection with ALPN "bastion/0" matching
// connectAndServe: the witness acts as TLS client and the bastion as TLS server.
func dialBastionPair(t *testing.T) (witnessConn, bastionConn *tls.Conn) {
	t.Helper()

	serverCert := newTestServerCert(t)
	_, clientKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(client): %v", err)
	}
	clientDER, err := selfSignedCertificate(clientKey)
	if err != nil {
		t.Fatalf("selfSignedCertificate: %v", err)
	}

	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{serverCert},
		ClientAuth:   tls.RequireAnyClientCert,
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		NextProtos:   []string{"bastion/0"},
	})
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	accepted := make(chan *tls.Conn, 1)
	acceptErr := make(chan error, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			acceptErr <- err
			return
		}
		tc := c.(*tls.Conn)
		if err := tc.Handshake(); err != nil {
			_ = tc.Close()
			acceptErr <- err
			return
		}
		accepted <- tc
	}()

	dctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	raw, err := (&tls.Dialer{
		Config: &tls.Config{
			Certificates: []tls.Certificate{{
				Certificate: [][]byte{clientDER},
				PrivateKey:  clientKey,
			}},
			InsecureSkipVerify: true, // self-signed test server cert
			MinVersion:         tls.VersionTLS13,
			MaxVersion:         tls.VersionTLS13,
			NextProtos:         []string{"bastion/0"},
		},
	}).DialContext(dctx, "tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("DialContext: %v", err)
	}
	wc := raw.(*tls.Conn)
	t.Cleanup(func() { _ = wc.Close() })

	select {
	case err := <-acceptErr:
		t.Fatalf("bastion accept/handshake: %v", err)
	case bc := <-accepted:
		t.Cleanup(func() { _ = bc.Close() })
		if got := wc.ConnectionState().NegotiatedProtocol; got != "bastion/0" {
			t.Fatalf("NegotiatedProtocol = %q, want %q", got, "bastion/0")
		}
		return wc, bc
	case <-dctx.Done():
		t.Fatalf("timed out waiting for bastion accept: %v", dctx.Err())
	}
	return nil, nil
}

func newReverseHTTP2Client(t *testing.T, conn net.Conn) *http.Client {
	t.Helper()
	var protos http.Protocols
	protos.SetUnencryptedHTTP2(true)

	var once sync.Once
	tr := &http.Transport{
		Protocols: &protos,
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			var c net.Conn
			once.Do(func() { c = conn })
			if c == nil {
				return nil, errors.New("reverse connection already consumed")
			}
			return c, nil
		},
	}
	t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr, Timeout: 5 * time.Second}
}

func TestServeBastionConn_ServesHTTP2AndUnblocksOnClose(t *testing.T) {
	t.Parallel()

	witnessConn, bastionConn := dialBastionPair(t)

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 2 {
			http.Error(w, "expected HTTP/2", http.StatusHTTPVersionNotSupported)
			return
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			var maxErr *http.MaxBytesError
			if errors.As(err, &maxErr) {
				http.Error(w, "too large", http.StatusRequestEntityTooLarge)
				return
			}
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body)
	})

	done := make(chan error, 1)
	go func() {
		done <- serveBastionConn(t.Context(), witnessConn, handler)
	}()

	client := newReverseHTTP2Client(t, bastionConn)

	// Verify normal request over reverse HTTP/2 on ALPN "bastion/0".
	want := []byte("checkpoint-payload")
	resp, err := client.Post("http://bastion.test/add-checkpoint", "text/plain", bytes.NewReader(want))
	if err != nil {
		t.Fatalf("POST failed: %v", err)
	}
	got, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if resp.StatusCode != http.StatusOK || !bytes.Equal(got, want) {
		t.Fatalf("got status=%d body=%q, want 200 %q", resp.StatusCode, got, want)
	}

	// Verify 16 KiB MaxBytesHandler enforcement.
	oversize := bytes.Repeat([]byte("a"), 16*1024+1)
	resp, err = client.Post("http://bastion.test/add-checkpoint", "text/plain", bytes.NewReader(oversize))
	if err != nil {
		t.Fatalf("oversize POST failed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversize status = %d, want %d", resp.StatusCode, http.StatusRequestEntityTooLarge)
	}

	// Verify serveBastionConn remains blocked while the connection is still open.
	select {
	case err := <-done:
		t.Fatalf("serveBastionConn returned early while conn still open: %v", err)
	case <-time.After(50 * time.Millisecond):
	}

	// Closing the peer connection must unblock serveBastionConn cleanly.
	_ = bastionConn.Close()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("serveBastionConn returned unexpected error after peer close: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for serveBastionConn to return after peer close")
	}
}

func TestServeBastionConn_ContextCancellation(t *testing.T) {
	t.Parallel()

	witnessConn, bastionConn := dialBastionPair(t)
	ctx, cancel := context.WithCancel(t.Context())

	done := make(chan error, 1)
	go func() {
		done <- serveBastionConn(ctx, witnessConn, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
	}()

	// Establish the HTTP/2 stream first so the connection is actively serving.
	client := newReverseHTTP2Client(t, bastionConn)
	resp, err := client.Get("http://bastion.test/ping")
	if err != nil {
		t.Fatalf("GET failed: %v", err)
	}
	_ = resp.Body.Close()

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("serveBastionConn returned unexpected error on cancel: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for serveBastionConn to exit after context cancellation")
	}
}

func TestServeBastionConn_PreCancelledContextClosesConn(t *testing.T) {
	t.Parallel()

	c1, c2 := net.Pipe()
	t.Cleanup(func() {
		_ = c1.Close()
		_ = c2.Close()
	})

	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	if err := serveBastionConn(ctx, c1, http.NotFoundHandler()); err != nil {
		t.Fatalf("serveBastionConn returned unexpected error: %v", err)
	}

	_ = c2.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := c2.Read(make([]byte, 1)); err == nil {
		t.Fatal("expected peer Read to fail after conn closed, got nil")
	}
}
