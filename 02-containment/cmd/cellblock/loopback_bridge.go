package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"net"
	"os/signal"
	"sync"
	"syscall"
)

func runLoopbackBridge(args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("_loopback-bridge", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		listenAddr string
		targetAddr string
	)
	fs.StringVar(&listenAddr, "listen", "", "loopback listen address inside netns")
	fs.StringVar(&targetAddr, "target", "", "host broker target address")

	if err := fs.Parse(args); err != nil {
		return 2
	}
	if listenAddr == "" || targetAddr == "" {
		fmt.Fprintln(stderr, "error: --listen and --target are required")
		return 2
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()

	if err := serveLoopbackBridge(ctx, listenAddr, targetAddr, nil); err != nil {
		fmt.Fprintf(stderr, "error: loopback bridge: %v\n", err)
		return 1
	}
	return 0
}

func serveLoopbackBridge(ctx context.Context, listenAddr, targetAddr string, readyCh chan<- string) error {
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return err
	}
	defer ln.Close()

	if readyCh != nil {
		readyCh <- ln.Addr().String()
	}

	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()

	var wg sync.WaitGroup
	defer wg.Wait()

	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		wg.Add(1)
		go func(src net.Conn) {
			defer wg.Done()
			defer src.Close()

			dst, dialErr := net.Dial("tcp", targetAddr)
			if dialErr != nil {
				return
			}
			defer dst.Close()

			var copyWG sync.WaitGroup
			copyWG.Add(2)
			go func() {
				defer copyWG.Done()
				_, _ = io.Copy(dst, src)
				if tc, ok := dst.(*net.TCPConn); ok {
					_ = tc.CloseWrite()
				}
			}()
			go func() {
				defer copyWG.Done()
				_, _ = io.Copy(src, dst)
				if tc, ok := src.(*net.TCPConn); ok {
					_ = tc.CloseWrite()
				}
			}()
			copyWG.Wait()
		}(conn)
	}
}
