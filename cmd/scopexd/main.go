// Command scopexd serves the Scopex JSON API behind an HTTPS reverse proxy.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/magrathean-uk/scopex/internal/server"
	"github.com/magrathean-uk/scopex/internal/version"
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
	initLog := flag.Bool("init-log", false, "create a new transparency log if the database has none; for the first start only")
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.Parse()
	if flag.NArg() != 0 {
		return errors.New("unexpected command argument")
	}
	if *showVersion {
		_, err := fmt.Println(version.String())
		return err
	}
	logger.Info("scopexd starting", "version", version.String())
	cfg, err := server.LoadConfig(*file)
	if err != nil {
		return err
	}
	cfg.InitLog = *initLog
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	startup, cancel := context.WithTimeout(ctx, 60*time.Second)
	app, err := server.New(startup, cfg, server.Options{Logger: logger})
	cancel()
	if err != nil {
		return err
	}
	defer app.Close()
	for _, warning := range cfg.Warnings() {
		logger.Warn("configuration warning", "warning", warning)
	}

	listener, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return fmt.Errorf("could not listen on the configured address: %w", err)
	}
	httpd := &http.Server{
		Handler: app, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second,
		WriteTimeout: 35 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16 << 10,
		ErrorLog: log.New(httpLog{logger}, "", 0),
	}
	served := make(chan error, 1)
	go func() { served <- httpd.Serve(listener) }()
	logger.Info("scopexd listening", "address", listener.Addr().String())
	select {
	case err := <-served:
		if !errors.Is(err, http.ErrServerClosed) {
			return fmt.Errorf("HTTP listener failed: %w", err)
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

// httpLog takes the messages of net/http itself. Most of them can repeat what a
// client sent, so only their occurrence is logged. A failed accept names the
// listener alone and is passed on.
type httpLog struct{ logger *slog.Logger }

func (h httpLog) Write(message []byte) (int, error) {
	if cause, found := strings.CutPrefix(string(message), "http: Accept error: "); found {
		h.logger.Error("HTTP listener could not accept a connection", "error", strings.TrimSpace(cause))
	} else {
		h.logger.Warn("HTTP server reported a fault")
	}
	return len(message), nil
}
