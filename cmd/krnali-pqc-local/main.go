// Command krnali-pqc-local is an opt-in desktop companion. It is not part
// of the Kubernetes image and never probes destinations it discovers.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
	"time"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdout, os.Stderr); err != nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, out, diag io.Writer) error {
	usage := errors.New("usage: krnali-pqc-local laptop|browser [-json] [-help]")
	if len(args) == 0 {
		return usage
	}
	f := flag.NewFlagSet(args[0], flag.ContinueOnError)
	f.SetOutput(diag)
	asJSON := f.Bool("json", false, "emit newline-delimited JSON instead of terminal output")
	var interval time.Duration
	var hosts, all bool
	switch args[0] {
	case "laptop":
		f.DurationVar(&interval, "interval", 0, "time between snapshots, 2s or longer (zero for one snapshot)")
		f.BoolVar(&all, "all", false, "include processes with no visible network sockets in the table")
	case "browser":
		f.BoolVar(&hosts, "show-hosts", false, "display hostnames instead of per-run aliases")
	default:
		return usage
	}
	if err := f.Parse(args[1:]); err != nil {
		return err
	}
	if f.NArg() != 0 {
		return usage
	}
	if args[0] == "browser" {
		return launchBrowser(ctx, out, diag, *asJSON, hosts)
	}
	if interval != 0 && (interval < 2*time.Second || interval > 24*time.Hour) {
		return errors.New("interval must be zero or between 2s and 24h")
	}
	enc := json.NewEncoder(out)
	for {
		snapshot, err := collect(ctx)
		if ctx.Err() != nil {
			return nil
		}
		if err != nil {
			return err
		}
		if *asJSON {
			err = enc.Encode(snapshot)
		} else {
			err = snapshot.table(out, all)
		}
		if err != nil {
			return err
		}
		if interval == 0 {
			return nil
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(interval):
		}
	}
}
