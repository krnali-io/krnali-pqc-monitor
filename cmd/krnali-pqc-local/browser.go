package main

import (
	"bufio"
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strings"
	"time"
)

// Decode only fields used to classify transport metadata. Never request
// bodies, headers, cookies, browser storage or scripts from the browser.
type response struct {
	URL                                                 string
	Protocol                                            string
	ConnectionID                                        int64
	ConnectionReused                                    bool
	FromDiskCache, FromServiceWorker, FromPrefetchCache bool
	SecurityState                                       string
	SecurityDetails                                     struct{ Protocol, KeyExchangeGroup string }
}
type event struct {
	ID                int
	Error             json.RawMessage
	Method, SessionID string
	Params            struct {
		SessionID, RequestID       string
		Response, RedirectResponse *response
	}
}

type browserObservation struct {
	ObservedAt   time.Time `json:"observedAt"`
	Host         string    `json:"host"`
	ConnectionID int64     `json:"connectionId,omitempty"`
	Reused       bool      `json:"reused"`
	Protocol     string    `json:"protocol,omitempty"`
	TLS          string    `json:"tls,omitempty"`
	Group        string    `json:"group,omitempty"`
	Outcome      string    `json:"outcome"`
	Reason       string    `json:"reason,omitempty"`
}

func browserResult(r *response, key []byte, showHosts bool) (browserObservation, bool) {
	var o browserObservation
	if r == nil || r.FromDiskCache || r.FromServiceWorker || r.FromPrefetchCache {
		return o, false
	}
	u, err := url.Parse(r.URL)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" {
		return o, false
	}
	o.ObservedAt = time.Now().UTC()
	o.Host = strings.ToLower(u.Hostname())
	if !showHosts {
		mac := hmac.New(sha256.New, key)
		mac.Write([]byte(o.Host))
		o.Host = fmt.Sprintf("site-%x", mac.Sum(nil)[:6])
	}
	o.Protocol = r.Protocol
	o.ConnectionID = r.ConnectionID
	o.Reused = r.ConnectionReused
	o.Outcome = "unknown"
	if u.Scheme == "http" {
		o.Reason = "HTTP without HTTPS"
		return o, true
	}
	o.TLS = r.SecurityDetails.Protocol
	o.Group = r.SecurityDetails.KeyExchangeGroup
	switch {
	case r.SecurityState != "secure":
		o.Reason = "browser did not report secure transport"
	case o.ConnectionID <= 0:
		o.Reason = "connection ID unavailable"
	case o.Group == "":
		o.Reason = "key exchange group unavailable"
	default:
		switch o.Group {
		case "X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024":
			if o.TLS == "TLS 1.3" || o.TLS == "QUIC" {
				o.Outcome = "hybrid"
			}
		case "X25519", "P-256", "P-384", "P-521", "secp256r1", "secp384r1", "secp521r1":
			if o.TLS == "TLS 1.3" || o.TLS == "TLS 1.2" || o.TLS == "QUIC" {
				o.Outcome = "classical"
			}
		}
		if o.Outcome == "unknown" {
			o.Reason = "unrecognised protocol or group"
		}
	}
	return o, true
}

func (o browserObservation) print(out io.Writer, asJSON bool) error {
	if asJSON {
		return json.NewEncoder(out).Encode(o)
	}
	conn := "—"
	if o.ConnectionID > 0 {
		conn = fmt.Sprintf("#%d", o.ConnectionID)
		if o.Reused {
			conn += " reused"
		}
	}
	note := ""
	if o.Reason != "" {
		note = "  " + o.Reason
	}
	_, err := fmt.Fprintf(out, "%s  %-17s  %-15s  %-9s  %-8s  %-21s  %s%s\n",
		o.ObservedAt.Local().Format("15:04:05"), cleanField(o.Host), conn, cleanField(o.Protocol), cleanField(o.TLS), cleanField(o.Group), o.Outcome, note)
	return err
}

// Protocol labels can come from an untrusted peer. Keep terminal output inert.
func cleanField(s string) string {
	if s == "" {
		return "—"
	}
	return strings.Map(func(r rune) rune {
		if r < 32 || r > 126 {
			return '?'
		}
		return r
	}, s)
}

type stream struct {
	out, diag         io.Writer
	asJSON, showHosts bool
	key               []byte
	cached            map[string]bool
	ready             bool
}

func newStream(out, diag io.Writer, asJSON, showHosts bool) *stream {
	return &stream{out: out, diag: diag, asJSON: asJSON, showHosts: showHosts, key: []byte(rand.Text()), cached: make(map[string]bool)}
}

func (s *stream) observe(e event) error {
	id := e.SessionID + "\x00" + e.Params.RequestID
	var r *response
	switch e.Method {
	case "Network.requestServedFromCache":
		if len(s.cached) >= 8192 {
			return errors.New("too many pending cache events")
		}
		s.cached[id] = true
		return nil
	case "Network.requestWillBeSent":
		r = e.Params.RedirectResponse
	case "Network.responseReceived":
		r = e.Params.Response
	case "Network.loadingFinished", "Network.loadingFailed":
		delete(s.cached, id)
		return nil
	default:
		return nil
	}
	if s.cached[id] {
		delete(s.cached, id)
		return nil
	}
	if o, ok := browserResult(r, s.key, s.showHosts); ok {
		return o.print(s.out, s.asJSON)
	}
	return nil
}

// The DevTools pipe uses NUL-delimited JSON. Fail closed on oversized
// messages without writing potentially sensitive event data to diagnostics.
func (s *stream) readEvents(reader io.Reader, send func(string, string, any) error, ready chan<- struct{}) error {
	b := bufio.NewReaderSize(reader, 4<<20)
	for {
		raw, err := b.ReadSlice(0)
		if errors.Is(err, io.EOF) && len(raw) == 0 {
			return nil
		}
		if err != nil {
			return errors.New("incomplete or oversized Chrome event")
		}
		var e event
		if json.Unmarshal(bytes.TrimSuffix(raw, []byte{0}), &e) != nil {
			return errors.New("invalid Chrome event")
		}
		if e.Error != nil {
			return errors.New("Chrome rejected monitoring")
		}
		if e.Method == "Target.attachedToTarget" {
			if err := send("Network.enable", e.Params.SessionID, map[string]int{"maxPostDataSize": 0}); err != nil {
				return err
			}
			continue
		}
		// Request 1 configures auto-attachment. Later replies are Network.enable.
		if e.ID > 1 && !s.ready {
			s.ready = true
			fmt.Fprintln(s.diag, "Monitoring this temporary Chrome session. Browse now. Ctrl+C closes it.")
			if !s.asJSON {
				fmt.Fprintln(s.diag, "TIME      SITE               CONNECTION       HTTP       TLS       GROUP                  RESULT")
			}
			close(ready)
		}
		if err := s.observe(e); err != nil {
			return err
		}
	}
}
