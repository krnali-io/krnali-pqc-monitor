package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"sync"
	"syscall"
	"time"
)

func chromePath() string {
	paths := []string{"/usr/bin/google-chrome", "/usr/bin/chromium", "/usr/bin/chromium-browser"}
	if runtime.GOOS == "darwin" {
		paths = []string{
			"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
			"/Applications/Chromium.app/Contents/MacOS/Chromium",
		}
	}
	for _, path := range paths {
		if info, err := os.Stat(path); err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0111 != 0 {
			return path
		}
	}
	return ""
}

func launchBrowser(ctx context.Context, out, diag io.Writer, asJSON, hosts bool) error {
	path := chromePath()
	if path == "" {
		return errors.New("Chrome or Chromium not found in the standard installation paths")
	}
	fmt.Fprintln(diag, "Starting a separate temporary Chrome profile. Use test pages only. Keep personal accounts and downloads out of this window.")
	return session(ctx, path, []string{"about:blank"}, newStream(out, diag, asJSON, hosts))
}

// Only a freshly spawned browser can access this pipe. No listening
// socket, existing profile, tab selection or outside client is involved.
func session(ctx context.Context, path string, extra []string, s *stream) error {
	profile, err := os.MkdirTemp("", "krnali-pqc-chrome-")
	if err != nil {
		return errors.New("cannot create private Chrome profile")
	}
	defer func() {
		if os.RemoveAll(profile) != nil {
			fmt.Fprintln(s.diag, "Temporary profile cleanup failed. Remove the krnali-pqc-chrome directory from your temporary folder.")
		}
	}()
	input, send, err := os.Pipe()
	if err != nil {
		return errors.New("cannot create Chrome pipe")
	}
	defer input.Close()
	defer send.Close()
	receive, output, err := os.Pipe()
	if err != nil {
		return errors.New("cannot create Chrome pipe")
	}
	defer receive.Close()
	defer output.Close()
	args := []string{"--user-data-dir=" + profile, "--remote-debugging-pipe", "--no-first-run", "--no-default-browser-check", "--disable-sync", "--disable-background-networking", "--disable-extensions"}
	args = append(args, extra...)
	cmd := exec.Command(path, args...)
	cmd.ExtraFiles = []*os.File{input, output}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if cmd.Start() != nil {
		return errors.New("could not launch the isolated browser")
	}
	input.Close()
	output.Close()
	done := make(chan struct{})
	go func() { cmd.Wait(); close(done) }()
	var mu sync.Mutex
	seq := 0
	write := func(method, session string, params any) error {
		mu.Lock()
		defer mu.Unlock()
		seq++
		msg := map[string]any{"id": seq, "method": method, "params": params}
		if session != "" {
			msg["sessionId"] = session
		}
		data, e := json.Marshal(msg)
		if e != nil {
			return errors.New("cannot configure Chrome")
		}
		if _, e = send.Write(append(data, 0)); e != nil {
			return errors.New("Chrome pipe closed")
		}
		return nil
	}
	ready := make(chan struct{})
	readDone := make(chan error, 1)
	defer func() {
		select {
		case <-done:
		default:
			go write("Browser.close", "", struct{}{})
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				cmd.Process.Kill()
				<-done
			}
		}
		send.Close()
		receive.Close()
		<-readDone
	}()
	go func() {
		defer close(readDone)
		readDone <- s.readEvents(receive, write, ready)
	}()
	if err := write("Target.setAutoAttach", "", map[string]any{
		"autoAttach": true, "waitForDebuggerOnStart": false, "flatten": true,
		"filter": []map[string]string{{"type": "page"}, {"type": "iframe"}},
	}); err != nil {
		return err
	}
	timer := time.NewTimer(20 * time.Second)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return nil
	case <-timer.C:
		return errors.New("timed out waiting for an isolated Chrome tab")
	case err := <-readDone:
		if err != nil {
			return err
		}
		return errors.New("Chrome closed before monitoring started")
	case <-ready:
	}
	select {
	case <-ctx.Done():
		return nil
	case err := <-readDone:
		return err
	case <-done:
		return nil
	}
}
