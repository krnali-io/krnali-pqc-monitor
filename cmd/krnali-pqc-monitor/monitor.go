package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"strconv"
	"sync"
	"time"
)

type target struct {
	name, host string
	port       int
}

func (t target) address() string { return net.JoinHostPort(t.host, strconv.Itoa(t.port)) }

// Identity follows the actual service even when the display label changes.
func (t target) id() string { return fmt.Sprintf("tls-%x", sha256.Sum256([]byte(t.address()))) }

const (
	hybrid    = "hybrid"
	classical = "classical"
	unknown   = "unknown"
)

type observation struct {
	Name       string    `json:"name"`
	ID         string    `json:"id"`
	ObservedAt time.Time `json:"observedAt"`
	Outcome    string    `json:"outcome"`
	TLS        string    `json:"tls,omitempty"`
	Group      string    `json:"group,omitempty"`
	Reason     string    `json:"reason,omitempty"`
}

type snapshot struct {
	Inventory    []evidence    `json:"inventory,omitempty"`
	RunID        string        `json:"runId"`
	StartedAt    time.Time     `json:"startedAt"`
	FinishedAt   time.Time     `json:"finishedAt"`
	Status       string        `json:"status"`
	Observations []observation `json:"observations"`
}

func measure(ctx context.Context, targets []target, timeout time.Duration, pool *x509.CertPool) snapshot {
	s := snapshot{StartedAt: time.Now().UTC(), Status: "completed", Observations: make([]observation, len(targets))}
	var wg sync.WaitGroup
	// Keep deterministic config order even when sites have different latency.
	workers := min(4, len(targets))
	for i := range workers {
		wg.Go(func() {
			for n := i; n < len(targets); n += workers {
				t := targets[n]
				deadline, cancel := context.WithTimeout(ctx, timeout)
				cs, err := handshake(deadline, t, pool)
				cancel()
				s.Observations[n] = classify(t, cs, err)
			}
		})
	}
	wg.Wait()
	for _, o := range s.Observations {
		if o.Outcome == unknown {
			s.Status = "degraded"
		}
	}
	s.FinishedAt = time.Now().UTC()
	return s
}

// One fresh authenticated TLS handshake per configured endpoint. Send no
// application payload. Offer both kinds of group in the same ClientHello.
func handshake(ctx context.Context, t target, pool *x509.CertPool) (tls.ConnectionState, error) {
	raw, err := (&net.Dialer{}).DialContext(ctx, "tcp", t.address())
	if err != nil {
		return tls.ConnectionState{}, err
	}
	defer raw.Close()
	conn := tls.Client(raw, &tls.Config{
		RootCAs: pool, ServerName: t.host, MinVersion: tls.VersionTLS12,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024, tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521},
	})
	if err := conn.HandshakeContext(ctx); err != nil {
		return tls.ConnectionState{}, err
	}
	return conn.ConnectionState(), nil
}

func classify(t target, cs tls.ConnectionState, err error) observation {
	o := observation{Name: t.name, ID: t.id(), ObservedAt: time.Now().UTC(), Outcome: unknown}
	if err != nil {
		// Network errors may include IPs or arbitrary strings from the peer.
		var network net.Error
		var dns *net.DNSError
		var verify *tls.CertificateVerificationError
		switch {
		case errors.As(err, &verify):
			o.Reason = "certificate verification failed"
		case errors.As(err, &network) && network.Timeout():
			o.Reason = "timeout"
		case errors.As(err, &dns):
			o.Reason = "DNS lookup failed"
		default:
			o.Reason = "connection or handshake failed"
		}
		return o
	}
	if !cs.HandshakeComplete || cs.DidResume || len(cs.VerifiedChains) == 0 {
		o.Reason = "no fresh authenticated handshake"
		return o
	}
	o.TLS = tls.VersionName(cs.Version)
	o.Group = cs.CurveID.String()
	switch cs.CurveID {
	case tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024:
		if cs.Version == tls.VersionTLS13 {
			o.Outcome = hybrid
		}
	case tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521:
		o.Outcome = classical
	}
	if o.Outcome == unknown {
		o.Reason = "unrecognized key exchange"
	}
	return o
}
