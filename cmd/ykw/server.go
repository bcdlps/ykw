package main

import (
	"bcdlps/ykw/internal/bootstrap"
	"bcdlps/ykw/internal/conf"
	"bufio"
	"context"
	"fmt"
	"io"
	"log"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"
)

func runServerForeground() {
	if conf.Debug {
		log.SetFlags(log.LstdFlags | log.Lshortfile | log.Lmicroseconds)
		log.Println("debug logs on")
	} else {
		log.SetFlags(log.LstdFlags)
	}

	if err := writePIDFile(os.Getpid()); err != nil {
		log.Printf("write pid file failed: %v", err)
	} else {
		defer removePIDFile()
	}

	bootstrap.Setup()
	defer bootstrap.Release()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	cmdCh := make(chan string, 1)
	go readConsoleCommands(os.Stdin, cmdCh)

	fmt.Println("running in foreground; type 'help' for commands or 'quit' to exit")

	for {
		select {
		case <-ctx.Done():
			fmt.Println("\ngot signal, stopping...")
			return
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
				fmt.Println("commands: status, help, quit, exit, stop")
			case "status":
				fmt.Printf("up (pid=%d, debug=%v)\n", os.Getpid(), conf.Debug)
			case "quit", "exit", "stop":
				fmt.Println("stopping server...")
				return
			default:
				fmt.Printf("unknown command %q, try 'help'\n", cmd)
			}
		}
	}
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
