package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"
	"unicode"
)

type socket struct {
	Protocol  string `json:"protocol"`
	State     string `json:"state"`
	LocalPort int    `json:"localPort,omitempty"`
	PeerPort  int    `json:"peerPort,omitempty"`
	PeerScope string `json:"peerScope,omitempty"`
	Outcome   string `json:"outcome"`
}
type process struct {
	PID     int      `json:"pid"`
	Name    string   `json:"name"`
	Sockets []socket `json:"sockets,omitempty"`
}
type inventory struct {
	ObservedAt time.Time  `json:"observedAt"`
	Scope      string     `json:"scope"`
	Processes  []*process `json:"processes"`
	Warnings   []string   `json:"warnings,omitempty"`
}

func collect(parent context.Context) (inventory, error) {
	ctx, cancel := context.WithTimeout(parent, 12*time.Second)
	defer cancel()
	var empty inventory
	var lsof string
	switch runtime.GOOS {
	case "darwin":
		lsof = "/usr/sbin/lsof"
	case "linux":
		lsof = "/usr/bin/lsof"
	default:
		return empty, errors.New("laptop inventory supports macOS and Linux")
	}
	// Read only executable names, never command arguments or environment.
	ps := exec.CommandContext(ctx, "/bin/ps", "-axo", "pid=,comm=")
	ps.Env = []string{"LC_ALL=C"}
	names, err := ps.Output()
	if err != nil {
		return empty, errors.New("cannot read the local process list")
	}
	// Disable hostname and service-name lookups.
	cmd := exec.CommandContext(ctx, lsof, "-nP", "-iTCP", "-iUDP", "-FpcfPnT")
	cmd.Env = []string{"LC_ALL=C"}
	var warnings bytes.Buffer
	cmd.Stderr = &warnings
	data, err := cmd.Output()
	if ctx.Err() != nil {
		return empty, errors.New("local snapshot timed out")
	}
	if errors.Is(err, os.ErrNotExist) {
		return empty, errors.New("install lsof to collect local socket metadata")
	}
	if err != nil && len(data) == 0 && (warnings.Len() > 0 || cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != 1) {
		return empty, errors.New("could not read local sockets with lsof")
	}
	inv, parseErr := parseInventory(names, data)
	if err != nil || warnings.Len() > 0 || len(data) == 0 {
		inv.Warnings = append(inv.Warnings, "Some sockets may be missing. Encryption cannot be inferred from this list.")
	}
	return inv, parseErr
}

func cleanName(raw string) string {
	name := filepath.Base(strings.TrimSpace(raw))
	return strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return '?'
		}
		return r
	}, name)
}

func address(s string) (int, string) {
	h, p, err := net.SplitHostPort(s)
	if err != nil {
		return 0, "unknown"
	}
	port, _ := strconv.ParseUint(p, 10, 16)
	h, _, _ = strings.Cut(h, "%")
	ip := net.ParseIP(h)
	scope := "other"
	switch {
	case ip == nil:
		scope = "unknown"
	case ip.IsLoopback():
		scope = "loopback"
	case ip.IsPrivate() || ip.IsLinkLocalUnicast():
		scope = "private"
	}
	return int(port), scope
}

func parseInventory(names, data []byte) (inventory, error) {
	inv := inventory{ObservedAt: time.Now().UTC(), Scope: "visible processes and TCP/UDP sockets; key exchange unverified"}
	byPID := map[int]*process{}
	scans := bufio.NewScanner(bytes.NewReader(names))
	for scans.Scan() {
		line := strings.TrimSpace(scans.Text())
		pos := strings.IndexAny(line, " \t")
		if pos < 1 {
			continue
		}
		pid, err := strconv.Atoi(line[:pos])
		if err == nil && pid >= 0 {
			byPID[pid] = &process{PID: pid, Name: cleanName(line[pos:])}
		}
	}
	if scans.Err() != nil || len(byPID) == 0 {
		return inv, errors.New("invalid process list")
	}
	var app *process
	var sock *socket
	// lsof field order within each file varies between operating systems.
	finish := func() {
		if app != nil && sock != nil && (sock.Protocol == "TCP" || sock.Protocol == "UDP") {
			if sock.State == "" {
				sock.State = "UNKNOWN"
				if sock.Protocol == "UDP" && sock.LocalPort > 0 {
					sock.State = "BOUND"
				}
				if sock.PeerPort != 0 {
					sock.State = "PEER"
				}
			}
			app.Sockets = append(app.Sockets, *sock)
		}
		sock = nil
	}
	scans = bufio.NewScanner(bytes.NewReader(data))
	for scans.Scan() {
		line := scans.Text()
		if len(line) < 2 {
			continue
		}
		v := line[1:]
		switch line[0] {
		case 'p':
			finish()
			app = nil
			if pid, err := strconv.Atoi(v); err == nil && pid > 0 {
				app = byPID[pid]
				if app == nil {
					app = &process{PID: pid}
					byPID[pid] = app
				}
			}
		case 'c':
			if app != nil && app.Name == "" {
				app.Name = cleanName(v)
			}
		case 'f':
			finish()
			sock = &socket{Outcome: "unknown"}
		case 'P':
			if sock != nil {
				sock.Protocol = v
			}
		case 'T':
			if sock != nil && strings.HasPrefix(v, "ST=") {
				sock.State = cleanName(v[3:])
			}
		case 'n':
			if sock == nil {
				continue
			}
			local, peer, connected := strings.Cut(v, "->")
			sock.LocalPort, _ = address(local)
			if connected {
				sock.PeerPort, sock.PeerScope = address(peer)
			}
		}
	}
	finish()
	if scans.Err() != nil {
		return inv, errors.New("incomplete socket listing")
	}
	for _, p := range byPID {
		inv.Processes = append(inv.Processes, p)
	}
	sort.Slice(inv.Processes, func(i, j int) bool { return inv.Processes[i].PID < inv.Processes[j].PID })
	return inv, nil
}

func (inv inventory) table(out io.Writer, all bool) error {
	var b bytes.Buffer
	w := tabwriter.NewWriter(&b, 0, 4, 3, ' ', 0)
	fmt.Fprintln(w, "PID\tPROCESS\tTCP\tUDP\tPEERS\tLISTEN\tKEY EXCHANGE")
	count, sockets := 0, 0
	for _, p := range inv.Processes {
		if len(p.Sockets) > 0 {
			count++
			sockets += len(p.Sockets)
		} else if !all {
			continue
		}
		tcp, udp, peer, listen := 0, 0, 0, 0
		for _, s := range p.Sockets {
			if s.Protocol == "UDP" {
				udp++
			} else {
				tcp++
			}
			if s.PeerScope != "" {
				peer++
			}
			if s.State == "LISTEN" {
				listen++
			}
		}
		outcome := "unknown"
		if len(p.Sockets) == 0 {
			outcome = "—"
		}
		fmt.Fprintf(w, "%d\t%s\t%d\t%d\t%d\t%d\t%s\n", p.PID, p.Name, tcp, udp, peer, listen, outcome)
	}
	w.Flush()
	var summary bytes.Buffer
	fmt.Fprintf(&summary, "\nKrnali PQC Monitor  /  %s  /  %d processes visible, %d with sockets, %d sockets\n", inv.ObservedAt.Local().Format("15:04:05"), len(inv.Processes), count, sockets)
	for _, warning := range inv.Warnings {
		fmt.Fprintln(&summary, warning)
	}
	if _, err := summary.WriteTo(out); err != nil {
		return err
	}
	_, err := b.WriteTo(out)
	return err
}
