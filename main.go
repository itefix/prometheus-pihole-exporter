// Command pihole-exporter exports statistics of one or more Pi-hole DNS
// servers to Prometheus.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

// collect queries all instances in parallel and writes their metrics. A failed
// instance is reported as pihole_up 0 and does not affect the others.
func (cfg *config) collect(ctx context.Context, w io.Writer) (failed int) {
	ctx, cancel := context.WithTimeout(ctx, cfg.timeout)
	defer cancel()

	type result struct {
		stats    *stats
		err      error
		duration time.Duration
	}
	results := make([]result, len(cfg.instances))
	var wg sync.WaitGroup
	for n, i := range cfg.instances {
		wg.Go(func() {
			start := time.Now()
			s, err := fetch(ctx, i, cfg.topItems)
			results[n] = result{s, err, time.Since(start)}
		})
	}
	wg.Wait()

	r := registry{}
	r.add("pihole_exporter_build_info", "gauge", "Version of the exporter", 1, "version", version)
	for n, i := range cfg.instances {
		res := results[n]
		r.add("pihole_up", "gauge", "Whether the Pi-hole API could be read", boolValue(res.err == nil), "pihole", i.name)
		r.add("pihole_scrape_duration_seconds", "gauge", "Time spent reading the Pi-hole API", res.duration.Seconds(), "pihole", i.name)
		if res.err != nil {
			failed++
			log.Printf("%s: %v", i.name, res.err)
			continue
		}
		addStats(r, i.name, res.stats)
	}
	r.write(w)
	return failed
}

func (cfg *config) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/metrics", func(w http.ResponseWriter, r *http.Request) {
		var body strings.Builder
		cfg.collect(r.Context(), &body)
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		io.WriteString(w, body.String())
	})
	// Health covers the exporter only; Pi-hole failures show up as pihole_up.
	mux.HandleFunc("/health", func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, "OK")
	})
	mux.HandleFunc("/{$}", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		io.WriteString(w, `<!DOCTYPE html><html><head><title>Pi-hole Exporter</title></head><body><h1>Pi-hole Prometheus Exporter</h1><p><a href="/metrics">Metrics</a> | <a href="/health">Health</a></p></body></html>`)
	})
	return mux
}

func serve(cfg *config) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	server := &http.Server{
		Addr:              cfg.listen,
		Handler:           cfg.handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      cfg.timeout + 10*time.Second,
		IdleTimeout:       2 * time.Minute,
	}
	failed := make(chan error, 1)
	go func() { failed <- server.ListenAndServe() }()
	log.Printf("pihole-exporter %s listening on %s", version, cfg.listen)
	for _, i := range cfg.instances {
		log.Printf("instance %s at %s", i.name, i.url)
	}

	select {
	case err := <-failed:
		return err
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		err := server.Shutdown(shutdown)
		return errors.Join(err, cfg.logout(shutdown))
	}
}

// logout frees the sessions held on the Pi-holes.
func (cfg *config) logout(ctx context.Context) error {
	var errs []error
	for _, i := range cfg.instances {
		if err := i.logout(ctx); err != nil {
			errs = append(errs, fmt.Errorf("%s: logout: %w", i.name, err))
		}
	}
	return errors.Join(errs...)
}

// healthcheck queries the running server; the container image has no shell or
// HTTP client to do it.
func healthcheck(listen string) error {
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		return err
	}
	switch host {
	case "0.0.0.0":
		host = "127.0.0.1"
	case "::":
		host = "::1"
	}
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Get("http://" + net.JoinHostPort(host, port) + "/health")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("health endpoint returned %s", resp.Status)
	}
	return nil
}

func run(command string) error {
	switch command {
	case "version":
		fmt.Println("Pi-hole Exporter " + version)
		return nil
	case "healthcheck":
		return healthcheck(listenAddress(os.Getenv))
	case "serve", "collect":
	default:
		return fmt.Errorf("unknown command %q (use serve, collect, healthcheck or version)", command)
	}

	cfg, err := loadConfig(os.Getenv)
	if err != nil {
		return err
	}
	if command == "serve" {
		return serve(cfg)
	}
	failed := cfg.collect(context.Background(), os.Stdout)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := cfg.logout(ctx); err != nil {
		log.Print(err)
	}
	if failed > 0 {
		return fmt.Errorf("%d of %d instances failed", failed, len(cfg.instances))
	}
	return nil
}

func main() {
	command := "serve"
	if len(os.Args) > 1 {
		command = os.Args[1]
	}
	if err := run(command); err != nil {
		log.Fatal(err)
	}
}
