package main

import (
	"bcdlps/ykw/internal/conf"
	"bcdlps/ykw/internal/daemon"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"strings"
	"text/tabwriter"
)

type cliOptions struct {
	init       bool
	server     bool
	start      bool
	stop       bool
	restart    bool
	status     bool
	reload     bool
	secret     string
	adminUser  string
	adminEmail string
}

type modeCommand struct {
	name   string
	usage  string
	target *bool
	run    func() error
	noExit bool
}

func main() {
	opts, err := parseArgs(os.Args[1:])
	if err != nil {
		fmt.Fprintf(os.Stderr, "bad args: %v\n\n", err)
		printUsage()
		os.Exit(1)
	}

	if opts.secret != "" {
		fmt.Println("work in progress")
		return
	}

	for _, cmd := range modeCommands(&opts) {
		if !*cmd.target {
			continue
		}
		if cmd.run == nil {
			return
		}
		if err := cmd.run(); err != nil {
			if cmd.noExit {
				return
			}
			log.Fatalf("%s failed: %v", cmd.name, err)
		}
		return
	}

	printUsage()
}

func modeCommands(opts *cliOptions) []modeCommand {
	return []modeCommand{
		{
			name:   "init",
			usage:  "initialize admin user and system info",
			target: &opts.init,
			run: func() error {
				return runInit(opts.adminUser, opts.adminEmail)
			},
		},
		{
			name:   "server",
			usage:  "run in foreground with interactive shell",
			target: &opts.server,
			run: func() error {
				runServerForeground()
				return nil
			},
		},
		{
			name:   "start",
			usage:  "start in background",
			target: &opts.start,
			run:    daemon.StartDaemon,
		},
		{
			name:   "stop",
			usage:  "stop background process",
			target: &opts.stop,
			run:    daemon.StopDaemon,
		},
		{
			name:   "restart",
			usage:  "restart background process",
			target: &opts.restart,
			run:    daemon.RestartDaemon,
		},
		{
			name:   "status",
			usage:  "check if it's running",
			target: &opts.status,
			run: func() error {
				daemon.PrintDaemonStatus()
				return nil
			},
			noExit: true,
		},
		{
			name:   "reload",
			usage:  "reload configuration",
			target: &opts.reload,
			run:    runReloadCLI,
		},
	}
}

func runReloadCLI() error {
	if pid, running := daemon.ReadRunningPID(); running {
		if err := daemon.SignalReloadProcess(pid); err != nil {
			return err
		}
		fmt.Printf("sent SIGHUP to running process (pid=%d)\n", pid)
		return nil
	}

	if err := conf.Reload(); err != nil {
		return err
	}
	fmt.Println("config reloaded")
	return nil
}

func parseArgs(args []string) (cliOptions, error) {
	var opts cliOptions

	fs := flag.NewFlagSet("ykw", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	cmds := modeCommands(&opts)
	for i := range cmds {
		fs.BoolVar(cmds[i].target, cmds[i].name, false, cmds[i].usage)
	}
	fs.StringVar(&opts.secret, "secret", "", "rotate secrets: cookie, jwt, hash, crypto, or all")
	fs.BoolVar(&conf.Debug, "debug", false, "enable debug logs (server mode only)")

	fs.StringVar(&opts.adminUser, "admin-user", "", "initial admin username (with -init)")
	fs.StringVar(&opts.adminEmail, "admin-email", "", "initial admin email (with -init)")

	if err := fs.Parse(args); err != nil {
		return opts, err
	}
	if fs.NArg() > 0 {
		return opts, fmt.Errorf("unexpected args: %s", strings.Join(fs.Args(), " "))
	}

	var selected []string
	for _, cmd := range cmds {
		if *cmd.target {
			selected = append(selected, "-"+cmd.name)
		}
	}
	if opts.secret != "" {
		selected = append(selected, "-secret")
	}
	if len(selected) > 1 {
		return opts, fmt.Errorf("pick only one of %s", strings.Join(selected, ", "))
	}
	if conf.Debug && !opts.server {
		return opts, errors.New("-debug only works with -server")
	}

	hasAdminFlag := opts.adminUser != "" || opts.adminEmail != ""
	if hasAdminFlag && !opts.init {
		return opts, errors.New("-admin-user/-admin-email only work with -init")
	}
	if opts.init {
		opts.adminUser = strings.TrimSpace(opts.adminUser)
		opts.adminEmail = strings.TrimSpace(opts.adminEmail)
		if opts.adminUser == "" {
			return opts, errors.New("-admin-user is required with -init")
		}
		if opts.adminEmail == "" || !strings.Contains(opts.adminEmail, "@") {
			return opts, errors.New("valid -admin-email is required with -init")
		}
	}

	return opts, nil
}

func printUsage() {
	printUsageTo(os.Stdout)
}

func printUsageTo(out io.Writer) {
	_, _ = fmt.Fprintln(out, "Usage:")
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(w, "  ykw -init -admin-user <name> -admin-email <email>\tinitialize admin user and system info")
	_, _ = fmt.Fprintln(w, "  ykw -server [-debug]\trun in foreground with interactive shell")
	_, _ = fmt.Fprintln(w, "  ykw -start\tstart in background")
	_, _ = fmt.Fprintln(w, "  ykw -stop\tstop background process")
	_, _ = fmt.Fprintln(w, "  ykw -restart\trestart background process")
	_, _ = fmt.Fprintln(w, "  ykw -status\tcheck if it's running")
	_, _ = fmt.Fprintln(w, "  ykw -reload\treload configuration")
	_, _ = fmt.Fprintln(w, "  ykw -secret <target>\trotate secrets (cookie|jwt|hash|crypto|all)")
	_ = w.Flush()

	_, _ = fmt.Fprintln(out, "\nCommands (foreground):")
	w = tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(w, "  status\tshow pid and debug flag")
	_, _ = fmt.Fprintln(w, "  reload\treload configuration in foreground")
	_, _ = fmt.Fprintln(w, "  help\tshow commands")
	_, _ = fmt.Fprintln(w, "  quit / exit / stop\tstop server")
	_ = w.Flush()
}
