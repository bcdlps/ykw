package main

import (
	"bcdlps/ykw/internal/conf"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"strings"
	"text/tabwriter"
)

const (
	pidFilePath = "data/daemon/ykw.pid"
	logFilePath = "data/daemon/ykw.log"
)

type cliOptions struct {
	server  bool
	start   bool
	stop    bool
	restart bool
	status  bool
}

func main() {
	opts, err := parseArgs(os.Args[1:])
	if err != nil {
		fmt.Fprintf(os.Stderr, "bad args: %v\n\n", err)
		printUsage()
		os.Exit(1)
	}

	switch {
	case opts.server:
		runServerForeground()
	case opts.start:
		if err := startDaemon(); err != nil {
			log.Fatalf("start failed: %v", err)
		}
	case opts.stop:
		if err := stopDaemon(); err != nil {
			log.Fatalf("stop failed: %v", err)
		}
	case opts.restart:
		if err := restartDaemon(); err != nil {
			log.Fatalf("restart failed: %v", err)
		}
	case opts.status:
		printDaemonStatus()
	default:
		printUsage()
	}
}

func parseArgs(args []string) (cliOptions, error) {
	var opts cliOptions

	fs := flag.NewFlagSet("ykw", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	fs.BoolVar(&opts.server, "server", false, "run server in foreground")
	fs.BoolVar(&opts.start, "start", false, "start daemon in background")
	fs.BoolVar(&opts.stop, "stop", false, "stop background daemon")
	fs.BoolVar(&opts.restart, "restart", false, "restart background daemon")
	fs.BoolVar(&opts.status, "status", false, "show daemon status")
	fs.BoolVar(&conf.Debug, "debug", false, "enable debug logs (server mode only)")

	if err := fs.Parse(args); err != nil {
		return opts, err
	}
	if fs.NArg() > 0 {
		return opts, fmt.Errorf("unexpected args: %s", strings.Join(fs.Args(), " "))
	}

	modeCount := 0
	for _, b := range []bool{opts.server, opts.start, opts.stop, opts.restart, opts.status} {
		if b {
			modeCount++
		}
	}
	if modeCount > 1 {
		return opts, errors.New("pick only one of -server, -start, -stop, -restart, or -status")
	}
	if conf.Debug && !opts.server {
		return opts, errors.New("--debug only works with -server")
	}

	return opts, nil
}

func printUsage() {
	printUsageTo(os.Stdout)
}

func printUsageTo(out io.Writer) {
	_, _ = fmt.Fprintln(out, "Usage:")
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(w, "  ykw -server [--debug]\trun in foreground with interactive shell")
	_, _ = fmt.Fprintln(w, "  ykw -start\tstart in background")
	_, _ = fmt.Fprintln(w, "  ykw -stop\tstop background process")
	_, _ = fmt.Fprintln(w, "  ykw -restart\trestart background process")
	_, _ = fmt.Fprintln(w, "  ykw -status\tcheck if it's running")
	_ = w.Flush()

	_, _ = fmt.Fprintln(out, "\nCommands (foreground):")
	w = tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(w, "  status\tshow pid and debug flag")
	_, _ = fmt.Fprintln(w, "  help\tshow commands")
	_, _ = fmt.Fprintln(w, "  quit / exit / stop\tstop server")
	_ = w.Flush()
}
