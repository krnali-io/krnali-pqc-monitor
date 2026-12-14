package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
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

// Opt-in only. A dedicated headless browser loads a local test page with
// two loopback origins. Trust is pinned to the test server's key in this
// temporary session. No change is made to any system or user trust store.
func TestBrowserLoopback(t *testing.T) {
	if os.Getenv("PQC_TEST_CHROME") != "1" {
		t.Skip("set PQC_TEST_CHROME=1 for local browser integration")
	}
	path := chromePath()
	if path == "" {
		t.Fatal("Chrome not installed")
	}
	dir := t.TempDir()
	t.Setenv("TMPDIR", dir)
	// Use a fresh key for this run, even though the fixture is loopback-only.
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := x509.Certificate{SerialNumber: big.NewInt(1), IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, &cert, &cert, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	server := func(group tls.CurveID) *httptest.Server {
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Access-Control-Allow-Origin", "*")
			fmt.Fprint(w, "sample")
		}))
		srv.TLS = &tls.Config{Certificates: []tls.Certificate{leaf}, CurvePreferences: []tls.CurveID{group}, MinVersion: tls.VersionTLS13}
		srv.StartTLS()
		t.Cleanup(srv.Close)
		return srv
	}
	a, b := server(tls.X25519), server(tls.X25519MLKEM768)
	pin := sha256.Sum256(a.Certificate().RawSubjectPublicKeyInfo)
	html := fmt.Sprintf(`<script>setInterval(async()=>{
  for (const host of ['%s','%s']) await (await fetch(host+'/demo?private-test=1')).text()
 },350)</script>`, a.URL, b.URL)
	index := filepath.Join(dir, "fixture.html")
	if err := os.WriteFile(index, []byte(html), 0600); err != nil {
		t.Fatal(err)
	}
	args := []string{"--headless=new", "--ignore-certificate-errors-spki-list=" + base64.StdEncoding.EncodeToString(pin[:]), "file://" + index}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	var diag bytes.Buffer
	observations := &capture{stop: cancel}
	s := newStream(observations, &diag, true, false)
	err = session(ctx, path, args, s)
	if err != nil {
		t.Fatalf("%v %s", err, diag.String())
	}
	if !observations.hybrid || !observations.classical || !observations.reused {
		t.Fatalf("missing browser evidence: %+v %s", observations, diag.String())
	}
	if matches, _ := filepath.Glob(filepath.Join(dir, "krnali-pqc-chrome-*")); len(matches) > 0 {
		t.Error("profile not cleaned up")
	}
	t.Logf("verified hybrid, classical and reused connections in %d responses", observations.count)
}

type capture struct {
	stop                      context.CancelFunc
	hybrid, classical, reused bool
	count                     int
	last                      browserObservation
}

func (c *capture) Write(p []byte) (int, error) {
	if strings.Contains(string(p), "private-test") || strings.Contains(string(p), "127.0.0.1") {
		return 0, fmt.Errorf("private URL exposed")
	}
	var o browserObservation
	if err := json.Unmarshal(p, &o); err != nil {
		return 0, err
	}
	c.count++
	c.last = o
	if o.Outcome == "hybrid" {
		c.hybrid = true
	}
	if o.Outcome == "classical" {
		c.classical = true
	}
	if o.Reused {
		c.reused = true
	}
	if c.hybrid && c.classical && c.reused {
		c.stop()
	}
	return len(p), nil
}
