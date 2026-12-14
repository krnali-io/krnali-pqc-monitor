package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func file(t *testing.T, data string) string {
	t.Helper()
	name := filepath.Join(t.TempDir(), "input")
	if err := os.WriteFile(name, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	return name
}

func TestTargetValidation(t *testing.T) {
	good := `{"name":"edge-1","host":"gateway.default.svc.cluster.local","port":443}`
	cfg := func(s string) string { return `{"targets":[` + s + `]}` }
	parsed, err := readTargets(file(t, cfg(good)))
	if err != nil || len(parsed) != 1 || parsed[0].address() != "gateway.default.svc.cluster.local:443" {
		t.Fatal(parsed, err)
	}
	for _, bad := range []string{
		"{}", cfg(""), cfg(good) + "{}", cfg(good + "," + good),
		cfg(good + "," + strings.Replace(good, "edge-1", "other", 1)),
		cfg(good + "," + strings.Replace(good, "gateway", "other", 1)),
		strings.Replace(cfg(good), "443", "0", 1), strings.Replace(cfg(good), "443", "65536", 1),
		strings.Replace(cfg(good), "443", `443,"port":443`, 1),
		strings.Replace(cfg(good), "443", `443,"insecure":true`, 1),
		strings.Replace(cfg(good), "port", "PORT", 1),
		strings.Replace(cfg(good), "gateway", "127.0.0.1/32", 1),
		strings.Replace(cfg(good), "gateway", "*", 1),
		cfg(strings.Repeat(good+",", maxTargets) + good),
		strings.Repeat(" ", 65<<10) + cfg(good),
	} {
		if _, err := readTargets(file(t, bad)); err == nil {
			t.Fatal("accepted invalid config")
		}
	}
	for _, bad := range []string{"127.0.0.1", "::1", "x..tld", "x-.invalid", "edge:443", "https://example.org", "host #", "1", "", strings.Repeat("a", 64)} {
		if validDNS(bad) {
			t.Errorf("accepted DNS name %q", bad)
		}
	}
}

func TestArguments(t *testing.T) {
	for _, bad := range [][]string{{}, {"-config", "a", "-timeout", "16s"}, {"-config", "a", "-timeout", "0s"}, {"-config", "a", "-insecure"}, {"-config", "a", "other"}} {
		if _, err := parseArgs(bad, io.Discard); err == nil {
			t.Error("accepted invalid arguments")
		}
	}
	var diag bytes.Buffer
	if run(t.Context(), []string{"-timeout", "confidential"}, io.Discard, &diag) != 2 || strings.Contains(diag.String(), "confidential") {
		t.Fatal("unsafe flag error")
	}
}

// Keep TLS fixtures fully local, including trust anchors.
func localCertificate(t *testing.T) (tls.Certificate, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func fixture(t *testing.T, cert tls.Certificate, group tls.CurveID, v uint16) target {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("unexpected application traffic") }))
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, CurvePreferences: []tls.CurveID{group}, MinVersion: v, MaxVersion: v}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return target{"fixture", "localhost", srv.Listener.Addr().(*net.TCPAddr).Port}
}

func TestNegotiatedGroups(t *testing.T) {
	cert, ca := localCertificate(t)
	pool, err := roots(file(t, ca))
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		g    tls.CurveID
		v    uint16
		want string
	}{
		{tls.X25519MLKEM768, tls.VersionTLS13, hybrid},
		{tls.SecP256r1MLKEM768, tls.VersionTLS13, hybrid},
		{tls.SecP384r1MLKEM1024, tls.VersionTLS13, hybrid},
		{tls.X25519, tls.VersionTLS13, classical},
		{tls.CurveP256, tls.VersionTLS12, classical},
	} {
		t.Run(test.g.String(), func(t *testing.T) {
			targetSite := fixture(t, cert, test.g, test.v)
			s := measure(t.Context(), []target{targetSite}, time.Second, pool)
			o := s.Observations[0]
			if s.Status != "completed" || o.Outcome != test.want || o.Group != test.g.String() || o.TLS != tls.VersionName(test.v) {
				t.Fatalf("%+v", s)
			}
		})
	}
}

func TestUnknownPreservesScope(t *testing.T) {
	cert, _ := localCertificate(t)
	_, wrong := localCertificate(t)
	pool, err := roots(file(t, wrong))
	if err != nil {
		t.Fatal(err)
	}
	site := fixture(t, cert, tls.X25519MLKEM768, tls.VersionTLS13)
	s := measure(t.Context(), []target{site}, time.Second, pool)
	if s.Status != "degraded" || s.Observations[0].Reason != "certificate verification failed" {
		t.Fatalf("%+v", s)
	}
	for _, cs := range []tls.ConnectionState{
		{}, {HandshakeComplete: true, CurveID: tls.X25519MLKEM768},
		{HandshakeComplete: true, CurveID: 65535, VerifiedChains: [][]*x509.Certificate{{}}},
		{HandshakeComplete: true, DidResume: true, CurveID: tls.X25519, VerifiedChains: [][]*x509.Certificate{{}}},
	} {
		if classify(site, cs, nil).Outcome != unknown {
			t.Fatal("insufficient evidence classified")
		}
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	stalled := target{"stalled", "localhost", listener.Addr().(*net.TCPAddr).Port}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	slow := measure(ctx, []target{stalled}, 100*time.Millisecond, pool)
	if slow.Observations[0].Reason != "timeout" || ctx.Err() != nil {
		t.Fatalf("%+v", slow)
	}
}

func TestStandalone(t *testing.T) {
	cert, ca := localCertificate(t)
	site := fixture(t, cert, tls.X25519, tls.VersionTLS13)
	cfg := file(t, fmt.Sprintf(`{"targets":[{"name":"sample","host":"localhost","port":%d}]}`, site.port))
	var out, diag bytes.Buffer
	args := []string{"-config", cfg, "-target-ca-file", file(t, ca)}
	if code := run(t.Context(), args, &out, &diag); code != 0 {
		t.Fatal(code, diag.String())
	}
	var s snapshot
	if err := json.Unmarshal(out.Bytes(), &s); err != nil || s.RunID == "" || s.Observations[0].Outcome != classical || strings.Contains(out.String(), "localhost") {
		t.Fatal(out.String())
	}
	_, wrong := localCertificate(t)
	args[3] = file(t, wrong)
	out.Reset()
	if code := run(t.Context(), args, &out, &diag); code != 1 || !strings.Contains(out.String(), "unknown") {
		t.Fatal(code, out.String())
	}
}
