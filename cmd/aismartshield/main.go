// Command aismartshield is a data loss prevention proxy for LLM APIs. It
// sits in front of any OpenAI-compatible endpoint.
package main

import (
	"bufio"
	"context"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/Sympli250/aismartshield/internal/config"
	"github.com/Sympli250/aismartshield/internal/shield"
)

func main() {
	file := os.Getenv("AISS_CONFIG")
	if file == "" {
		file = "policy.yaml"
	}
	if len(os.Args) > 1 {
		file = os.Args[1]
	}
	cfg, err := config.Load(file)
	if err != nil {
		log.Fatalf("configuration : %v", err)
	}
	key := []byte(os.Getenv("AISS_HMAC_KEY"))
	if len(key) == 0 {
		log.Print("AISS_HMAC_KEY absente : les empreintes du journal changeront à chaque démarrage")
	}
	out := bufio.NewWriter(os.Stdout)
	srv, err := shield.New(cfg, lineWriter{out}, key)
	if err != nil {
		log.Fatalf("démarrage : %v", err)
	}
	hs := &http.Server{Addr: cfg.Listen, Handler: srv, ReadHeaderTimeout: 10 * time.Second}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	done := make(chan struct{})
	go func() {
		defer close(done)
		<-ctx.Done()
		shut, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		if err := hs.Shutdown(shut); err != nil {
			log.Printf("arrêt : %v", err)
		}
	}()
	log.Printf("AI Smart Shield écoute sur %s et relaie vers %s", cfg.Listen, cfg.Upstream)
	if err := hs.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
	// ListenAndServe returns as soon as Shutdown starts: wait for the
	// requests in flight (streams included) before leaving.
	<-done
}

// lineWriter flushes after each event, so that the journal is never late.
type lineWriter struct{ w *bufio.Writer }

func (l lineWriter) Write(p []byte) (int, error) {
	n, err := l.w.Write(p)
	if err == nil {
		err = l.w.Flush()
	}
	return n, err
}
