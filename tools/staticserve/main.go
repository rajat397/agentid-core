// Command staticserve serves a directory over loopback HTTP for local
// checks (playground screenshots, download-funnel verification).
//
// Usage:
//
//	staticserve --addr 127.0.0.1:PORT --dir DIR   serve until killed
//	staticserve --find-port                         print a free loopback port
package main

import (
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
)

func main() {
	addr := flag.String("addr", "", "listen address (serve mode)")
	dir := flag.String("dir", ".", "directory to serve")
	findPort := flag.Bool("find-port", false, "bind 127.0.0.1:0, print the port, exit")
	flag.Parse()

	seen := map[string]bool{}
	flag.Visit(func(f *flag.Flag) { seen[f.Name] = true })
	if *findPort && (seen["addr"] || seen["dir"]) {
		fmt.Fprintln(os.Stderr, "staticserve: --find-port cannot be combined with --addr/--dir")
		os.Exit(2)
	}
	if *findPort {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		port := ln.Addr().(*net.TCPAddr).Port
		_ = ln.Close()
		fmt.Println(port)
		return
	}
	if *addr == "" {
		fmt.Fprintln(os.Stderr, "usage: staticserve --addr 127.0.0.1:PORT --dir DIR | --find-port")
		os.Exit(2)
	}
	host, _, err := net.SplitHostPort(*addr)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
		if host != "localhost" {
			fmt.Fprintf(os.Stderr, "staticserve: refusing non-loopback listen address %q (dev-check tool only)\n", *addr)
			os.Exit(2)
		}
	}
	handler := http.FileServer(http.Dir(*dir))
	if err := http.ListenAndServe(*addr, handler); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
