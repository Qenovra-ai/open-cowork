package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"

	"github.com/open-cowork/egress-proxy/internal/proxy"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:3128", "loopback listen address")
	policyPath := flag.String("policy", "", "path to capability policy JSON file")
	caOut := flag.String("ca-out", "", "optional path to write public ephemeral CA PEM")
	flag.Parse()

	var pol proxy.Policy
	if *policyPath != "" {
		data, err := os.ReadFile(*policyPath)
		if err != nil {
			log.Fatalf("read policy: %v", err)
		}
		if err := json.Unmarshal(data, &pol); err != nil {
			log.Fatalf("parse policy: %v", err)
		}
	}

	enc := json.NewEncoder(os.Stdout)
	p, err := proxy.New(pol, func(ev proxy.DecisionEvent) {
		_ = enc.Encode(ev)
	})
	if err != nil {
		log.Fatalf("init proxy: %v", err)
	}

	if *caOut != "" {
		if err := os.MkdirAll(filepath.Dir(*caOut), 0o700); err != nil {
			log.Fatalf("mkdir ca-out: %v", err)
		}
		if err := os.WriteFile(*caOut, p.CA().CertPEM(), 0o644); err != nil {
			log.Fatalf("write ca-out: %v", err)
		}
	}

	fmt.Fprintf(os.Stderr, "opencowork egress-proxy listening on %s\n", *addr)
	log.Fatal(p.Server(*addr).ListenAndServe())
}
