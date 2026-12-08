// Command aismartshield is a data loss prevention proxy for LLM APIs. It
// sits in front of any OpenAI-compatible endpoint.
package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/Sympli250/aismartshield/internal/config"
	"github.com/Sympli250/aismartshield/internal/shield"
)

// version is set at build time.
var version = "dev"

func main() {
	if len(os.Args) > 1 && os.Args[1] == "healthcheck" {
		os.Exit(healthcheck())
	}
	if len(os.Args) > 1 && (os.Args[1] == "version" || os.Args[1] == "--version") {
		fmt.Println(version)
		return
	}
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
	stores := []string{}
	if cfg.Journal.StdoutOn() {
		stores = append(stores, "sortie standard")
	}
	srv, err := shield.New(cfg, os.Stdout, key)
	if err != nil {
		log.Fatalf("démarrage : %v", err)
	}
	// The journal is flushed, and its stores closed, on the way out.
	defer srv.Close()
	if uri := os.Getenv("AISS_MONGO_URI"); uri != "" {
		sink, err := shield.NewMongoSink(uri, cfg.Journal.MongoDatabase, cfg.Journal.MongoCollection, cfg.Journal.RetentionDays)
		if err != nil {
			log.Fatalf("journal MongoDB : %v", err)
		}
		srv.AddSink(sink)
		stores = append(stores, "MongoDB")
		log.Printf("journal : MongoDB %s.%s, rétention %d jours", cfg.Journal.MongoDatabase, cfg.Journal.MongoCollection, cfg.Journal.RetentionDays)
	}
	hs := &http.Server{Addr: cfg.Listen, Handler: srv, ReadHeaderTimeout: 10 * time.Second}

	// The administration console has its own listener and needs a key.
	var cs *http.Server
	if admin := os.Getenv("AISS_ADMIN_KEY"); admin != "" {
		if len(admin) < 16 {
			log.Fatal("AISS_ADMIN_KEY : 16 caractères au moins")
		}
		console := srv.Console(shield.ConsoleOptions{Key: admin, Version: version, Stores: stores})
		cs = &http.Server{Addr: cfg.Console.Listen, Handler: console, ReadHeaderTimeout: 10 * time.Second,
			ReadTimeout: 30 * time.Second, WriteTimeout: 30 * time.Second}
		go func() {
			log.Printf("console d'administration sur %s", cfg.Console.Listen)
			if err := cs.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Fatalf("console : %v", err)
			}
		}()
	} else {
		log.Print("AISS_ADMIN_KEY absente : console d'administration désactivée")
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	done := make(chan struct{})
	go func() {
		defer close(done)
		<-ctx.Done()
		shut, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		if cs != nil {
			_ = cs.Shutdown(shut)
		}
		if err := hs.Shutdown(shut); err != nil {
			log.Printf("arrêt : %v", err)
		}
	}()
	log.Printf("AI Smart Shield %s écoute sur %s et relaie vers %s (mode %s)", version, cfg.Listen, cfg.Upstream, cfg.Mode)
	if err := hs.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
	// ListenAndServe returns as soon as Shutdown starts: wait for the
	// requests in flight (streams included) before leaving.
	<-done
}

// healthcheck asks the local proxy for /health. It is the health check of
// the container image, which has no shell and no curl.
func healthcheck() int {
	addr := os.Getenv("AISS_LISTEN")
	if addr == "" {
		addr = ":4100"
	}
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return 1
	}
	c := http.Client{Timeout: 3 * time.Second}
	resp, err := c.Get("http://127.0.0.1:" + port + "/health")
	if err != nil {
		return 1
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 1
	}
	return 0
}
