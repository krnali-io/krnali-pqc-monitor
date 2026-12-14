package main

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"time"
)

const maxTargets = 32

type options struct {
	config, targetCA, evidenceFile string
	timeout                        time.Duration
}

func parseArgs(args []string, out io.Writer) (options, error) {
	var o options
	flags := flag.NewFlagSet("krnali-pqc-monitor", flag.ContinueOnError)
	// Flag errors can include the rejected argument. Print the usage separately
	// so accidental credentials in arguments never enter the log.
	flags.SetOutput(io.Discard)
	flags.StringVar(&o.config, "config", "", "path to JSON targets file (required)")
	flags.DurationVar(&o.timeout, "timeout", 8*time.Second, "per-target timeout, 1s to 15s")
	flags.StringVar(&o.evidenceFile, "evidence-file", "", "optional dated operator evidence JSON")
	flags.StringVar(&o.targetCA, "target-ca-file", "", "PEM bundle replacing target trust roots")
	if err := flags.Parse(args); err != nil {
		flags.SetOutput(out)
		flags.Usage()
		if errors.Is(err, flag.ErrHelp) {
			return o, flag.ErrHelp
		}
		return o, errors.New("invalid arguments")
	}
	if flags.NArg() != 0 || o.config == "" || o.timeout < time.Second || o.timeout > 15*time.Second {
		return o, errors.New("expected -config and an optional -timeout between 1s and 15s")
	}
	return o, nil
}

// Kubernetes projected volumes use symlinks. Check the opened file and cap
// reads even if the underlying file changes after Stat.
func readFile(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > limit {
		return nil, errors.New("expected bounded regular file")
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(b)) > limit {
		return nil, errors.New("input exceeds limit or cannot be read")
	}
	return b, nil
}

func roots(path string) (*x509.CertPool, error) {
	if path == "" {
		return nil, nil
	}
	b, err := readFile(path, 1<<20)
	pool := x509.NewCertPool()
	if err != nil || !pool.AppendCertsFromPEM(b) {
		return nil, errors.New("cannot load CA bundle")
	}
	return pool, nil
}

var label = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

func validDNS(name string) bool {
	if len(name) > 253 {
		return false
	}
	parts := strings.Split(name, ".")
	for _, v := range parts {
		if !label.MatchString(v) {
			return false
		}
	}
	return strings.ContainsAny(parts[len(parts)-1], "abcdefghijklmnopqrstuvwxyz")
}

// Decode object keys explicitly: encoding/json otherwise accepts duplicate
// keys and case variations that can silently change an approved target.
func object(data []byte, fields map[string]any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	token, err := dec.Token()
	if err != nil || token != json.Delim('{') {
		return errors.New("expected object")
	}
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return errors.New("invalid key")
		}
		name, ok := key.(string)
		if !ok || fields[name] == nil {
			return errors.New("unknown or duplicate key")
		}
		if err := dec.Decode(fields[name]); err != nil {
			return errors.New("invalid field value")
		}
		delete(fields, name)
	}
	if _, err := dec.Token(); err != nil || len(fields) > 0 {
		return errors.New("missing field or invalid object")
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("unexpected trailing data")
	}
	return nil
}

func readTargets(path string) ([]target, error) {
	raw, err := readFile(path, 64<<10)
	if err != nil {
		return nil, errors.New("expected a readable config up to 64 KiB")
	}
	var entries []json.RawMessage
	if err := object(raw, map[string]any{"targets": &entries}); err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	if len(entries) < 1 || len(entries) > maxTargets {
		return nil, errors.New("expected 1 to 32 targets")
	}
	var targets []target
	names, addresses := map[string]bool{}, map[string]bool{}
	for i, entry := range entries {
		var t target
		err := object(entry, map[string]any{"name": &t.name, "host": &t.host, "port": &t.port})
		if err != nil || !label.MatchString(t.name) || !validDNS(t.host) || t.port < 1 || t.port > 65535 {
			return nil, fmt.Errorf("target %d needs a lowercase name, DNS host and numeric port 1-65535", i+1)
		}
		if names[t.name] || addresses[t.address()] {
			return nil, fmt.Errorf("target %d repeats a name or endpoint", i+1)
		}
		names[t.name] = true
		addresses[t.address()] = true
		targets = append(targets, t)
	}
	return targets, nil
}
