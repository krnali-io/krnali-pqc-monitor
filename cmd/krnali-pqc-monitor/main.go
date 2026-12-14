// Command krnali-pqc-monitor checks one explicit list of TLS endpoints.
// A scheduler can invoke the executable once per observation interval.
package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

func run(ctx context.Context, args []string, out, diagnostics io.Writer) int {
	opt, err := parseArgs(args, diagnostics)
	if errors.Is(err, flag.ErrHelp) {
		return 0
	}
	if err != nil {
		fmt.Fprintln(diagnostics, err)
		return 2
	}
	targets, err := readTargets(opt.config)
	if err != nil {
		fmt.Fprintln(diagnostics, err)
		return 2
	}
	records, err := readEvidence(opt.evidenceFile)
	if err != nil {
		fmt.Fprintln(diagnostics, err)
		return 2
	}
	pool, err := roots(opt.targetCA)
	if err != nil {
		fmt.Fprintln(diagnostics, err)
		return 2
	}
	s := measure(ctx, targets, opt.timeout, pool)
	s.RunID = "tls-" + rand.Text()
	s.attachEvidence(records)
	failed := s.Status != "completed"
	if err := json.NewEncoder(out).Encode(s); err != nil {
		fmt.Fprintln(diagnostics, "cannot write observations")
		failed = true
	}
	if failed {
		return 1
	}
	return 0
}
