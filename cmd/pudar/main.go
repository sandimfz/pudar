// Command pudar is the Pudar application entry point: a personal
// memory vault whose memories expire unless they are revisited.
package main

import (
	"log"
	"net/http"
	"os"
	"time"

	"pudar/internal/auth"
	"pudar/internal/store"
	"pudar/internal/web"
)

func main() {
	password := os.Getenv("PUDAR_PASSWORD")
	if len(password) < 12 {
		log.Fatal("set PUDAR_PASSWORD to at least 12 characters")
	}
	addr := os.Getenv("PUDAR_ADDR")
	if addr == "" {
		addr = "127.0.0.1:8081"
	}
	dataDir := os.Getenv("PUDAR_DATA")
	if dataDir == "" {
		dataDir = "."
	}

	st, err := store.Open(dataDir)
	if err != nil {
		log.Fatal(err)
	}
	if err := st.PurgeExpired(time.Now()); err != nil {
		log.Fatal(err)
	}

	// Background expiry sweeper: destroy keys of memories whose
	// lifetime has ended, even if nobody opens the page.
	go func() {
		ticker := time.NewTicker(time.Minute)
		defer ticker.Stop()
		for now := range ticker.C {
			if err := st.PurgeExpired(now); err != nil {
				log.Println(err)
			}
		}
	}()

	log.Printf("Pudar listening on %s", addr)
	log.Fatal(http.ListenAndServe(addr, web.New(auth.New(password), st).Handler()))
}
