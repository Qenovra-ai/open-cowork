package proxy

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
)

func TestPX01_StripAttackerAuthAndInjectHostKey(t *testing.T) {
	var seenAuth, seenAPIKey, seenCookie string
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenAuth = r.Header.Get("Authorization")
		seenAPIKey = r.Header.Get("X-Api-Key")
		seenCookie = r.Header.Get("Cookie")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer upstream.Close()

	u, _ := url.Parse(upstream.URL)
	host, port := splitHostPortDefault(u.Host, 443)

	var mu sync.Mutex
	var events []DecisionEvent
	p, err := New(Policy{
		AllowLoopbackUnsafe: true,
		Rules: []Rule{{
			ID:           "allow-upstream-get",
			Host:         host,
			Ports:        []int{port},
			AllowMethods: []string{"GET"},
			PathPrefixes: []string{"/v1/"},
			MITM:         true,
			InjectHeaders: map[string]string{
				"Authorization": "Bearer host-real-key-never-in-sandbox",
			},
		}},
	}, func(ev DecisionEvent) {
		mu.Lock()
		events = append(events, ev)
		mu.Unlock()
	})
	if err != nil {
		t.Fatalf("New proxy: %v", err)
	}
	// Trust upstream httptest self-signed cert in test proxy transport.
	p.transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} //nolint:gosec

	proxySrv := httptest.NewServer(p)
	defer proxySrv.Close()
	proxyURL, _ := url.Parse(proxySrv.URL)

	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(p.CA().CertPEM())
	client := &http.Client{
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(proxyURL),
			TLSClientConfig: &tls.Config{RootCAs: pool},
		},
	}

	req, _ := http.NewRequest(http.MethodGet, upstream.URL+"/v1/status", nil)
	req.Header.Set("Authorization", "Bearer attacker-spoofed-key")
	req.Header.Set("X-Api-Key", "sk-ant-attacker-key")
	req.Header.Set("Cookie", "session=attacker")

	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("client.Do failed: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
	if seenAuth != "Bearer host-real-key-never-in-sandbox" {
		t.Fatalf("expected host key injected, got %q", seenAuth)
	}
	if seenAPIKey != "" || seenCookie != "" {
		t.Fatalf("expected attacker headers stripped, got x-api-key=%q cookie=%q", seenAPIKey, seenCookie)
	}

	// Verify POST on GET-only capability rule is denied (TEST-PX-02).
	postReq, _ := http.NewRequest(http.MethodPost, upstream.URL+"/v1/upload", strings.NewReader("secret"))
	postResp, err := client.Do(postReq)
	if err != nil {
		t.Fatalf("POST via proxy failed: %v", err)
	}
	defer postResp.Body.Close()
	if postResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for POST on GET-only rule, got %d", postResp.StatusCode)
	}
	var errBody map[string]any
	_ = json.NewDecoder(postResp.Body).Decode(&errBody)
	if errBody["error_type"] != "EGRESS_BLOCKED" {
		t.Fatalf("expected EGRESS_BLOCKED body, got %v", errBody)
	}
}

func TestPX02_SSRFMetadataBlocked(t *testing.T) {
	p, err := New(Policy{
		Rules: []Rule{{
			ID:           "wildcard-allow",
			Host:         "169.254.169.254",
			Ports:        []int{80},
			AllowMethods: []string{"GET"},
		}},
	}, nil)
	if err != nil {
		t.Fatalf("New proxy: %v", err)
	}
	proxySrv := httptest.NewServer(p)
	defer proxySrv.Close()
	proxyURL, _ := url.Parse(proxySrv.URL)

	client := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
	}
	resp, err := client.Get("http://169.254.169.254/latest/meta-data/")
	if err != nil {
		t.Fatalf("GET metadata failed unexpectedly: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 SSRF block for metadata IP, got %d", resp.StatusCode)
	}
}
