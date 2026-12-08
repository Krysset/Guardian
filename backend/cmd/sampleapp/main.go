// Command sampleapp runs the sample app (package sampleapp): a notes app that signs in through Guardian.
// The local stack starts it on http://localhost:3007 (docker-compose.yml, docs/LOCAL-SAMPLEAPP.md).
//
// Configuration, from the environment:
//
//	GUARDIAN_URL      Guardian's issuer URL (default http://localhost:3001)
//	APP_URL           where browsers reach the app (default http://localhost:3007)
//	LISTEN            the address to listen on (default :3007)
//	CLIENT_ID         the app's client id and secret, or instead:
//	CLIENT_SECRET
//	CREDENTIALS_FILE  a file with CLIENT_ID=... and CLIENT_SECRET=... lines, as `guardian apps create
//	                  --credentials-file` writes it
//	READER_GROUP      the group whose members may read notes (default sample-readers)
//	WRITER_GROUP      the group whose members may read and write them (default sample-writers)
package main

import (
	"bufio"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"time"

	"guardian/sampleapp"
)

func main() {
	log := slog.New(slog.NewTextHandler(os.Stdout, nil))
	cfg := sampleapp.Config{
		Issuer:       env("GUARDIAN_URL", "http://localhost:3001"),
		URL:          env("APP_URL", "http://localhost:3007"),
		ClientID:     os.Getenv("CLIENT_ID"),
		ClientSecret: os.Getenv("CLIENT_SECRET"),
		Permissions: map[string][]string{
			env("READER_GROUP", "sample-readers"): {sampleapp.Read},
			env("WRITER_GROUP", "sample-writers"): {sampleapp.Read, sampleapp.Write},
		},
		Logger: log,
	}
	if file := os.Getenv("CREDENTIALS_FILE"); file != "" {
		var err error
		if cfg.ClientID, cfg.ClientSecret, err = readCredentials(file); err != nil {
			log.Error("cannot read the credentials", "file", file, "error", err)
			os.Exit(2)
		}
	}
	app, err := sampleapp.New(cfg)
	if err != nil {
		log.Error("invalid configuration", "error", err)
		os.Exit(2)
	}
	addr := env("LISTEN", ":3007")
	log.Info("sample app listening", "addr", addr, "url", cfg.URL, "guardian", cfg.Issuer)
	srv := &http.Server{Addr: addr, Handler: app, ReadHeaderTimeout: 10 * time.Second}
	if err := srv.ListenAndServe(); err != nil {
		log.Error("stopped", "error", err)
		os.Exit(1)
	}
}

func env(name, fallback string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return fallback
}

// readCredentials reads CLIENT_ID and CLIENT_SECRET from a file of NAME=value lines.
func readCredentials(file string) (id, secret string, err error) {
	f, err := os.Open(file)
	if err != nil {
		return "", "", err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		name, value, _ := strings.Cut(strings.TrimSpace(sc.Text()), "=")
		switch name {
		case "CLIENT_ID":
			id = value
		case "CLIENT_SECRET":
			secret = value
		}
	}
	if err := sc.Err(); err != nil {
		return "", "", err
	}
	if id == "" || secret == "" {
		return "", "", errors.New("CLIENT_ID or CLIENT_SECRET is missing")
	}
	return id, secret, nil
}
