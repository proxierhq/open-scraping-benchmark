package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

const defaultAdapterBindAddr = "127.0.0.1:8090"

func main() {
	bindAddr := strings.TrimSpace(os.Getenv("ADAPTER_BIND_ADDR"))
	if bindAddr == "" {
		bindAddr = defaultAdapterBindAddr
	}

	mockSrv := NewMockServer(MockOptions{})
	srv := &http.Server{
		Addr:              bindAddr,
		Handler:           mockSrv.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	errCh := make(chan error, 1)
	go func() {
		log.Printf("mock-adapter listening on %s", bindAddr)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case err := <-errCh:
		if err != nil {
			log.Fatalf("mock-adapter server error: %v", err)
		}
	case <-ctx.Done():
		log.Printf("shutdown signal received; stopping mock-adapter")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			log.Fatalf("mock-adapter graceful shutdown failed: %v", err)
		}
		log.Printf("mock-adapter stopped cleanly")
	}
}
