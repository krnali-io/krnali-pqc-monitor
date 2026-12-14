package main

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"
	"testing"
)

func TestLocalInventory(t *testing.T) {
	names := []byte("   4 /Applications/Test App.app/Contents/MacOS/Test App\n   11 idle\n")
	meta := []byte("p4\ncTest\nf7\nPTCP\nn127.0.0.1:50000->192.0.2.1:443\nTST=ESTABLISHED\nf8\nPTCP\nTST=LISTEN\nn*:8080\nf9\nPUDP\nn[::1]:4000->[fe80::1%en0]:443\np20\ncnew\nf3\nPUDP\nn*:5353\n")
	inv, err := parseInventory(names, meta)
	if err != nil || len(inv.Processes) != 3 {
		t.Fatal(err, inv)
	}
	a, idle, newly := inv.Processes[0], inv.Processes[1], inv.Processes[2]
	if a.Name != "Test App" || len(a.Sockets) != 3 || idle.Name != "idle" || len(idle.Sockets) != 0 || newly.Name != "new" || newly.Sockets[0].State != "BOUND" {
		t.Fatal("incorrect PID association")
	}
	tcp, listen, udp := a.Sockets[0], a.Sockets[1], a.Sockets[2]
	if tcp.PeerPort != 443 || tcp.LocalPort != 50000 || tcp.State != "ESTABLISHED" || tcp.PeerScope != "other" || listen.State != "LISTEN" || listen.LocalPort != 8080 || udp.PeerScope != "private" || udp.PeerPort != 443 {
		t.Fatal(a.Sockets)
	}
	b, _ := json.Marshal(inv)
	for _, secret := range []string{"192.0.2.1", "127.0.0.1", "fe80", "Applications", "hybrid", "classical"} {
		if bytes.Contains(b, []byte(secret)) {
			t.Error("private field or fabricated group", secret)
		}
	}
	if strings.Count(string(b), `"outcome":"unknown"`) != 4 {
		t.Fatal("missing explicit unknown")
	}
	for _, all := range []bool{false, true} {
		var out bytes.Buffer
		if inv.table(&out, all) != nil || strings.Contains(out.String(), "idle") != all || !strings.Contains(out.String(), "Test App") {
			t.Error("wrong display filter")
		}
	}
	if _, err := parseInventory(nil, nil); err == nil {
		t.Error("empty ps accepted")
	}
}

func TestBrowserOutcomes(t *testing.T) {
	for _, tc := range []struct{ tls, group, state, want string }{
		{"TLS 1.3", "X25519MLKEM768", "secure", "hybrid"},
		{"TLS 1.3", "SecP256r1MLKEM768", "secure", "hybrid"},
		{"QUIC", "SecP384r1MLKEM1024", "secure", "hybrid"},
		{"TLS 1.3", "X25519", "secure", "classical"},
		{"TLS 1.2", "P-256", "secure", "classical"},
		{"TLS 1.3", "", "secure", "unknown"},
		{"TLS 1.3", "future", "secure", "unknown"},
		{"TLS 1.3", "X25519MLKEM768", "insecure", "unknown"},
		{"TLS 1.2", "X25519MLKEM768", "secure", "unknown"},
	} {
		r := response{URL: "https://site.example.org/private", ConnectionID: 32, SecurityState: tc.state}
		r.SecurityDetails.Protocol = tc.tls
		r.SecurityDetails.KeyExchangeGroup = tc.group
		o, ok := browserResult(&r, []byte("session"), true)
		if !ok || o.Outcome != tc.want || o.Host != "site.example.org" {
			t.Fatal(tc, o)
		}
		r.ConnectionID = 0
		if x, _ := browserResult(&r, nil, false); x.Outcome != "unknown" {
			t.Fatal("missing connection treated as proof")
		}
	}
}

func TestPrivacyAndReuse(t *testing.T) {
	var out bytes.Buffer
	s := newStream(&out, io.Discard, true, false)
	var msg event
	if err := json.Unmarshal([]byte(`{
  "method":"Network.responseReceived","sessionId":"a",
  "params":{"requestId":"req","response":{
    "url":"https://private.example.org/private?secret=123",
    "headers":{"Set-Cookie":"sensitive"},
    "protocol":"h2","connectionId":83,"securityState":"secure",
    "securityDetails":{"protocol":"TLS 1.3","keyExchangeGroup":"X25519"}
  }}
 }`), &msg); err != nil {
		t.Fatal(err)
	}
	if err := s.observe(msg); err != nil {
		t.Fatal(err)
	}
	msg.Params.Response.ConnectionReused = true
	if err := s.observe(msg); err != nil {
		t.Fatal(err)
	}
	got := out.String()
	for _, sensitive := range []string{"private", "secret", "sensitive", "example.org", "https://"} {
		if strings.Contains(got, sensitive) {
			t.Fatal("private metadata exposed")
		}
	}
	d := json.NewDecoder(&out)
	var first, second browserObservation
	if d.Decode(&first) != nil || d.Decode(&second) != nil || first.Outcome != "classical" || first.Reused || !second.Reused || first.Host != second.Host || first.ConnectionID != 83 || first.ConnectionID != second.ConnectionID {
		t.Error("bad connection identity")
	}
	other, _ := browserResult(msg.Params.Response, []byte("other"), false)
	if other.Host == first.Host {
		t.Fatal("alias stable across sessions")
	}
	out.Reset()
	cached := msg
	cached.Method = "Network.requestServedFromCache"
	s.observe(cached)
	s.observe(msg)
	for _, r := range []response{{FromDiskCache: true}, {FromServiceWorker: true}, {FromPrefetchCache: true}} {
		r.URL = "https://private.example.org/"
		msg.Params.Response = &r
		s.observe(msg)
	}
	if out.Len() != 0 {
		t.Fatal("cached response treated as live connection")
	}
	msg.Method = "Network.requestWillBeSent"
	msg.Params.RedirectResponse = &response{URL: "http://example.org", ConnectionID: 7}
	s.observe(msg)
	if !strings.Contains(out.String(), "HTTP without HTTPS") {
		t.Error("missing HTTP redirect")
	}
}

func TestInvalidModes(t *testing.T) {
	for _, a := range [][]string{nil, {"laptop", "-interval", "1s"}, {"laptop", "-interval", "-2s"}, {"browser", "-profile", "external"}, {"laptop", "-show-hosts"}, {"browser", "-all"}} {
		if err := run(t.Context(), a, io.Discard, io.Discard); err == nil {
			t.Error("invalid flags accepted")
		}
	}
}
