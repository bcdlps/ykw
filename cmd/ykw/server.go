package main

import (
	"bcdlps/ykw/internal/bootstrap"
	"bcdlps/ykw/internal/conf"
	"bcdlps/ykw/internal/daemon"
	"bufio"
	"fmt"
	"io"
	"log"
	"log/slog"
	"os"
	"os/signal"
	"strings"
)

func runServerForeground() {
	if conf.Debug {
		log.SetFlags(log.LstdFlags | log.Lshortfile | log.Lmicroseconds)
		log.Println("debug logs on")
	} else {
		log.SetFlags(log.LstdFlags)
	}

	if err := runInit(); err != nil {
		log.Printf("init failed: %v", err)
	}

	if err := daemon.WritePIDFile(os.Getpid()); err != nil {
		log.Printf("write pid file failed: %v", err)
	} else {
		defer daemon.RemovePIDFile()
	}

	bootstrap.Setup()
	defer bootstrap.Release()

	sigCh := make(chan os.Signal, 2)
	daemon.NotifyServerSignals(sigCh)
	defer signal.Stop(sigCh)

	cmdCh := make(chan string, 1)
	go readConsoleCommands(os.Stdin, cmdCh)

	fmt.Println("running in foreground; type 'help' for commands or 'quit' to exit")

	for {
		select {
		case sig := <-sigCh:
			if daemon.HandleServerSignal(sig) {
				fmt.Println("\ngot signal, stopping...")
				return
			}
		case line, ok := <-cmdCh:
			if !ok {
				cmdCh = nil
				continue
			}
			cmd := strings.ToLower(strings.TrimSpace(line))
			if cmd == "" {
				continue
			}
			slog.Debug("console command received", "cmd", cmd)

			switch cmd {
			case "help", "?":
				fmt.Println("commands: status, reload, help, quit, exit, stop")
			case "status":
				fmt.Printf("up (pid=%d, debug=%v)\n", os.Getpid(), conf.Debug)
			case "reload":
				reloadConfigNow("console")
			case "quit", "exit", "stop":
				fmt.Println("stopping server...")
				return
			default:
				fmt.Printf("unknown command %q, try 'help'\n", cmd)
			}
		}
	}
}

func reloadConfigNow(source string) {
	if err := conf.Reload(); err != nil {
		slog.Error("reload config failed", "source", source, "err", err)
		fmt.Printf("reload failed: %v\n", err)
		return
	}
	slog.Info("config reloaded", "source", source)
	fmt.Println("config reloaded")
}

func readConsoleCommands(r io.Reader, out chan<- string) {
	defer close(out)
	if r == nil {
		return
	}
	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		out <- scanner.Text()
	}
	if err := scanner.Err(); err != nil {
		slog.Warn("read stdin failed", "err", err)
	}
}
