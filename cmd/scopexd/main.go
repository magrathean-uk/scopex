// Command scopexd serves the Scopex JSON API behind an HTTPS reverse proxy.
package main

import (
	"context"
	"errors"
	"flag"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/magrathean-uk/scopex/internal/server"
)

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{
		ReplaceAttr: func(_ []string, attr slog.Attr) slog.Attr {
			if attr.Key == slog.TimeKey && attr.Value.Kind() == slog.KindTime {
				attr.Value = slog.TimeValue(attr.Value.Time().UTC())
			}
			return attr
		},
	}))
	if err := run(log); err != nil {
		log.Error("scopexd stopped", "error", err.Error())
		os.Exit(1)
	}
}

func run(logger *slog.Logger) error {
	file := flag.String("config", os.Getenv("SCOPEXD_CONFIG"), "JSON configuration file")
	flag.Parse()
	if flag.NArg() != 0 {
		return errors.New("unexpected command argument")
	}
	cfg, err := server.LoadConfig(*file)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	startup, cancel := context.WithTimeout(ctx, 60*time.Second)
	app, err := server.New(startup, cfg, server.Options{Logger: logger})
	cancel()
	if err != nil {
		return err
	}
	defer app.Close()

	listener, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return errors.New("could not listen on the configured address")
	}
	httpd := &http.Server{
		Handler: app, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second,
		WriteTimeout: 35 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16 << 10,
		// The default net/http error logger can print client-controlled data.
		ErrorLog: log.New(io.Discard, "", 0),
	}
	served := make(chan error, 1)
	go func() { served <- httpd.Serve(listener) }()
	logger.Info("scopexd listening", "address", listener.Addr().String())
	select {
	case err := <-served:
		if !errors.Is(err, http.ErrServerClosed) {
			return errors.New("HTTP listener failed")
		}
		return nil
	case <-ctx.Done():
		stop()
		shutdown, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := httpd.Shutdown(shutdown); err != nil {
			httpd.Close()
			return errors.New("graceful shutdown timed out")
		}
		logger.Info("scopexd shut down")
		return nil
	}
}
