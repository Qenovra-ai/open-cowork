package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	stdpath "path"
	"strings"
	"sync"
	"time"
)

// Rule defines a single capability egress rule (OCW-013 / REQ-NET-001).
// Rules match (session_id, host, port, pathPrefix, method).
type Rule struct {
	ID            string            `json:"id"`
	SessionID     string            `json:"session_id,omitempty"`     // empty matches all sessions
	Host          string            `json:"host"`                     // exact or *.example.com
	Ports         []int             `json:"ports,omitempty"`          // empty = 80/443
	AllowMethods  []string          `json:"allow_methods,omitempty"`  // empty = GET, HEAD
	PathPrefixes  []string          `json:"path_prefixes,omitempty"`  // empty = all paths
	DenyPaths     []string          `json:"deny_paths,omitempty"`     // checked before allow
	MITM          bool              `json:"mitm"`                     // true = terminate TLS for path/method/header enforcement
	StripHeaders  []string          `json:"strip_headers,omitempty"`  // extra headers to strip
	InjectHeaders map[string]string `json:"inject_headers,omitempty"` // literal values resolved from host vault at startup
}

// Policy defines the full proxy policy configuration.
type Policy struct {
	Rules               []Rule `json:"rules"`
	AllowLoopbackUnsafe bool   `json:"allow_loopback_unsafe,omitempty"` // ONLY for local integration/red-team tests
}

// DecisionEvent is emitted live to the host broker audit sink (OCW-028 / THREAT-07).
type DecisionEvent struct {
	Timestamp  string `json:"timestamp"`
	SessionID  string `json:"session_id"`
	Method     string `json:"method"`
	Host       string `json:"host"`
	Port       int    `json:"port"`
	Path       string `json:"path"`
	Decision   string `json:"decision"` // "allow" | "deny"
	RuleID     string `json:"rule_id,omitempty"`
	Reason     string `json:"reason"`
	AuthStrip  bool   `json:"auth_stripped"`
	AuthInject bool   `json:"auth_injected"`
}

// DefaultSensitiveHeaders are ALWAYS stripped from sandbox-originated requests
// before capability evaluation or outbound forwarding (THREAT-02 / TEST-PX-01).
var DefaultSensitiveHeaders = []string{
	"Authorization",
	"X-Api-Key",
	"X-Goog-Api-Key",
	"Cookie",
	"Proxy-Authorization",
	"X-Forwarded-For",
	"X-Real-Ip",
}

var blockedPrefixes = mustParsePrefixes([]string{
	"0.0.0.0/8",
	"10.0.0.0/8",
	"100.64.0.0/10",
	"127.0.0.0/8",
	"169.254.0.0/16",
	"172.16.0.0/12",
	"192.0.0.0/24",
	"192.168.0.0/16",
	"224.0.0.0/4",
	"240.0.0.0/4",
	"::/128",
	"::1/128",
	"fc00::/7",
	"fe80::/10",
	"ff00::/8",
})

func mustParsePrefixes(raw []string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(raw))
	for _, s := range raw {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

// EphemeralCA holds an in-memory ECDSA P-256 CA (private key NEVER written to disk).
type EphemeralCA struct {
	cert    *x509.Certificate
	key     *ecdsa.PrivateKey
	certPEM []byte
	mu      sync.Mutex
	cache   map[string]*tls.Certificate
}

// NewEphemeralCA creates a fresh in-memory root CA valid for 24h.
func NewEphemeralCA() (*EphemeralCA, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{Organization: []string{"OpenCowork Ephemeral Proxy CA"}, CommonName: "OpenCowork Egress CA"},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return &EphemeralCA{
		cert:    cert,
		key:     key,
		certPEM: pemBytes,
		cache:   make(map[string]*tls.Certificate),
	}, nil
}

// CertPEM returns the public CA certificate PEM for injection into sandbox trust stores.
func (ca *EphemeralCA) CertPEM() []byte {
	return append([]byte(nil), ca.certPEM...)
}

func (ca *EphemeralCA) signHost(host string) (*tls.Certificate, error) {
	host = strings.ToLower(strings.TrimSpace(host))
	ca.mu.Lock()
	defer ca.mu.Unlock()
	if cached, ok := ca.cache[host]; ok {
		return cached, nil
	}
	if len(ca.cache) >= 256 {
		clear(ca.cache)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: host},
		NotBefore:    now.Add(-5 * time.Minute),
		NotAfter:     now.Add(12 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if ip := net.ParseIP(host); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{host}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &leafKey.PublicKey, ca.key)
	if err != nil {
		return nil, err
	}
	tlsCert := &tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  leafKey,
	}
	ca.cache[host] = tlsCert
	return tlsCert, nil
}

// Proxy is the host-side capability egress proxy (OCW-013 / ADR-004).
type Proxy struct {
	policy     Policy
	ca         *EphemeralCA
	auditFn    func(DecisionEvent)
	transport  *http.Transport
	resolver   *net.Resolver
}

// New creates a hardened capability egress proxy.
func New(policy Policy, auditFn func(DecisionEvent)) (*Proxy, error) {
	ca, err := NewEphemeralCA()
	if err != nil {
		return nil, fmt.Errorf("create ephemeral CA: %w", err)
	}
	p := &Proxy{
		policy:   policy,
		ca:       ca,
		auditFn:  auditFn,
		resolver: net.DefaultResolver,
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	p.transport = &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			safeIP, err := p.resolveAndValidateIP(ctx, host)
			if err != nil {
				return nil, err
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(safeIP.String(), port))
		},
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		IdleConnTimeout:       60 * time.Second,
	}
	return p, nil
}

// CA returns the ephemeral root CA (public PEM only should be shared with sandboxes).
func (p *Proxy) CA() *EphemeralCA { return p.ca }

// Server returns an *http.Server configured with strict timeouts.
func (p *Proxy) Server(addr string) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           p,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}
}

func (p *Proxy) emit(ev DecisionEvent) {
	if p.auditFn != nil {
		ev.Timestamp = time.Now().UTC().Format(time.RFC3339Nano)
		p.auditFn(ev)
	}
}

func (p *Proxy) resolveAndValidateIP(ctx context.Context, host string) (netip.Addr, error) {
	host = strings.Trim(strings.TrimSpace(host), "[]")
	if addr, err := netip.ParseAddr(host); err == nil {
		unmapped := addr.Unmap()
		if err := p.checkAddr(unmapped); err != nil {
			return netip.Addr{}, err
		}
		return unmapped, nil
	}
	ips, err := p.resolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("dns lookup failed for %q: %w", host, err)
	}
	if len(ips) == 0 {
		return netip.Addr{}, fmt.Errorf("no IP addresses resolved for %q", host)
	}
	for _, rawIP := range ips {
		ip := rawIP.Unmap()
		if err := p.checkAddr(ip); err != nil {
			return netip.Addr{}, fmt.Errorf("ssrf blocked resolved IP %s for %q: %w", ip, host, err)
		}
	}
	return ips[0].Unmap(), nil
}

func (p *Proxy) checkAddr(ip netip.Addr) error {
	if p.policy.AllowLoopbackUnsafe && ip.IsLoopback() {
		return nil
	}
	for _, prefix := range blockedPrefixes {
		if prefix.Contains(ip) {
			return fmt.Errorf("address %s falls in denied range %s", ip, prefix)
		}
	}
	return nil
}

func matchHost(pattern, host string) bool {
	pattern = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(pattern), "."))
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if strings.HasPrefix(pattern, "*.") {
		suffix := pattern[1:] // ".example.com"
		return strings.HasSuffix(host, suffix) && host != suffix[1:]
	}
	return pattern == host
}

func matchPort(ports []int, port int) bool {
	if len(ports) == 0 {
		return port == 80 || port == 443
	}
	for _, p := range ports {
		if p == port {
			return true
		}
	}
	return false
}

func matchMethod(allowed []string, method string) bool {
	method = strings.ToUpper(method)
	if len(allowed) == 0 {
		return method == http.MethodGet || method == http.MethodHead
	}
	for _, m := range allowed {
		if strings.ToUpper(m) == method || m == "*" {
			return true
		}
	}
	return false
}

func matchPath(rule Rule, rawPath, escapedPath string) (bool, string) {
	lowerEscaped := strings.ToLower(escapedPath)
	if strings.Contains(lowerEscaped, "%2e%2e") || strings.Contains(rawPath, "..") || strings.Contains(lowerEscaped, "%2f") || strings.Contains(lowerEscaped, "\\") {
		return false, fmt.Sprintf("path %q contains forbidden traversal or encoded separator sequence", rawPath)
	}
	cleanPath := stdpath.Clean("/" + rawPath)
	for _, deny := range rule.DenyPaths {
		if strings.HasPrefix(cleanPath, stdpath.Clean("/"+deny)) {
			return false, fmt.Sprintf("path %q matches deny prefix %q", cleanPath, deny)
		}
	}
	if len(rule.PathPrefixes) == 0 {
		return true, ""
	}
	for _, prefix := range rule.PathPrefixes {
		if strings.HasPrefix(cleanPath, stdpath.Clean("/"+prefix)) {
			return true, ""
		}
	}
	return false, fmt.Sprintf("path %q not allowed by rule %q", cleanPath, rule.ID)
}

func (p *Proxy) findHostRule(sessionID, host string, port int) *Rule {
	for i := range p.policy.Rules {
		r := &p.policy.Rules[i]
		if r.SessionID != "" && r.SessionID != sessionID {
			continue
		}
		if matchHost(r.Host, host) && matchPort(r.Ports, port) {
			return r
		}
	}
	return nil
}

func (p *Proxy) evaluateRequest(sessionID, host string, port int, rawPath, escapedPath, method string) (*Rule, string) {
	for i := range p.policy.Rules {
		r := &p.policy.Rules[i]
		if r.SessionID != "" && r.SessionID != sessionID {
			continue
		}
		if !matchHost(r.Host, host) || !matchPort(r.Ports, port) {
			continue
		}
		if !matchMethod(r.AllowMethods, method) {
			return nil, fmt.Sprintf("method %s denied on %s by rule %s", method, host, r.ID)
		}
		ok, reason := matchPath(*r, rawPath, escapedPath)
		if !ok {
			return nil, reason
		}
		return r, ""
	}
	return nil, fmt.Sprintf("no capability rule allows %s %s:%d%s", method, host, port, rawPath)
}

func writeBlocked(w http.ResponseWriter, host, reason string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusForbidden)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"error_type": "EGRESS_BLOCKED",
		"domain":     host,
		"message":    reason,
	})
}

func sessionFromRequest(r *http.Request) string {
	if s := strings.TrimSpace(r.Header.Get("X-OpenCowork-Session")); s != "" {
		return s
	}
	if user, _, ok := r.BasicAuth(); ok && user != "" {
		return user
	}
	return "default"
}

func splitHostPortDefault(hostport string, defaultPort int) (string, int) {
	if h, pStr, err := net.SplitHostPort(hostport); err == nil {
		var p int
		_, _ = fmt.Sscanf(pStr, "%d", &p)
		if p > 0 {
			return h, p
		}
	}
	return strings.Trim(hostport, "[]"), defaultPort
}

// ServeHTTP handles both HTTP forward-proxy requests and HTTPS CONNECT requests.
func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		p.handleConnect(w, r)
		return
	}
	sessionID := sessionFromRequest(r)
	host, port := splitHostPortDefault(r.URL.Host, 80)
	if host == "" {
		host, port = splitHostPortDefault(r.Host, 80)
	}
	scheme := r.URL.Scheme
	if scheme == "" {
		scheme = "http"
	}
	p.forwardHTTP(w, r, sessionID, scheme, host, port)
}

func (p *Proxy) handleConnect(w http.ResponseWriter, r *http.Request) {
	sessionID := sessionFromRequest(r)
	host, port := splitHostPortDefault(r.Host, 443)
	rule := p.findHostRule(sessionID, host, port)
	if rule == nil {
		reason := fmt.Sprintf("CONNECT blocked: host %s:%d not in capability policy", host, port)
		p.emit(DecisionEvent{SessionID: sessionID, Method: http.MethodConnect, Host: host, Port: port, Decision: "deny", Reason: reason})
		writeBlocked(w, host, reason)
		return
	}

	if _, err := p.resolveAndValidateIP(r.Context(), host); err != nil {
		reason := fmt.Sprintf("CONNECT SSRF blocked: %v", err)
		p.emit(DecisionEvent{SessionID: sessionID, Method: http.MethodConnect, Host: host, Port: port, Decision: "deny", RuleID: rule.ID, Reason: reason})
		writeBlocked(w, host, reason)
		return
	}

	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijacking not supported", http.StatusInternalServerError)
		return
	}
	clientConn, _, err := hj.Hijack()
	if err != nil {
		return
	}
	_, _ = io.WriteString(clientConn, "HTTP/1.1 200 Connection Established\r\n\r\n")

	if !rule.MITM {
		p.emit(DecisionEvent{SessionID: sessionID, Method: http.MethodConnect, Host: host, Port: port, Decision: "allow", RuleID: rule.ID, Reason: "tunnel passthrough"})
		p.tunnelRaw(r.Context(), clientConn, host, port)
		return
	}

	p.handleMITM(clientConn, sessionID, host, port)
}

func (p *Proxy) tunnelRaw(ctx context.Context, clientConn net.Conn, host string, port int) {
	defer clientConn.Close()
	safeIP, err := p.resolveAndValidateIP(ctx, host)
	if err != nil {
		return
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	upstream, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(safeIP.String(), fmt.Sprintf("%d", port)))
	if err != nil {
		return
	}
	defer upstream.Close()
	go func() {
		_, _ = io.Copy(upstream, clientConn)
		_ = upstream.Close()
	}()
	_, _ = io.Copy(clientConn, upstream)
}

func (p *Proxy) handleMITM(clientConn net.Conn, sessionID, host string, port int) {
	leafCert, err := p.ca.signHost(host)
	if err != nil {
		_ = clientConn.Close()
		return
	}
	tlsConn := tls.Server(clientConn, &tls.Config{
		Certificates: []tls.Certificate{*leafCert},
		MinVersion:   tls.VersionTLS12,
	})
	defer tlsConn.Close()
	if err := tlsConn.SetDeadline(time.Now().Add(60 * time.Second)); err != nil {
		return
	}
	if err := tlsConn.Handshake(); err != nil {
		return
	}
	reader := bufio.NewReader(tlsConn)
	for {
		_ = tlsConn.SetDeadline(time.Now().Add(60 * time.Second))
		req, err := http.ReadRequest(reader)
		if err != nil {
			return
		}
		rw := newBufferedResponseWriter(tlsConn)
		p.forwardHTTP(rw, req, sessionID, "https", host, port)
		rw.flush()
		if req.Close {
			return
		}
	}
}

const maxProxyBodyBytes int64 = 16 << 20 // 16 MiB

func (p *Proxy) forwardHTTP(w http.ResponseWriter, r *http.Request, sessionID, scheme, host string, port int) {
	path := r.URL.Path
	if path == "" {
		path = "/"
	}
	escapedPath := r.URL.EscapedPath()
	if escapedPath == "" {
		escapedPath = "/"
	}
	rule, denyReason := p.evaluateRequest(sessionID, host, port, path, escapedPath, r.Method)
	if rule == nil {
		p.emit(DecisionEvent{
			SessionID: sessionID,
			Method:    r.Method,
			Host:      host,
			Port:      port,
			Path:      path,
			Decision:  "deny",
			Reason:    denyReason,
		})
		writeBlocked(w, host, denyReason)
		return
	}

	outURL := *r.URL
	outURL.Scheme = scheme
	outURL.Host = net.JoinHostPort(host, fmt.Sprintf("%d", port))
	outReq, err := http.NewRequestWithContext(r.Context(), r.Method, outURL.String(), r.Body)
	if err != nil {
		writeBlocked(w, host, err.Error())
		return
	}
	outReq.Host = outURL.Host
	outReq.Header = r.Header.Clone()
	outReq.Header.Del("X-OpenCowork-Session")

	// Mandatory stripping of sandbox-supplied credentials (THREAT-02 / TEST-PX-01).
	authStripped := false
	for _, h := range DefaultSensitiveHeaders {
		if outReq.Header.Get(h) != "" {
			authStripped = true
		}
		outReq.Header.Del(h)
	}
	for _, h := range rule.StripHeaders {
		if outReq.Header.Get(h) != "" {
			authStripped = true
		}
		outReq.Header.Del(h)
	}

	// Host-side credential injection ONLY on outbound leg.
	authInjected := false
	for k, v := range rule.InjectHeaders {
		outReq.Header.Set(k, v)
		authInjected = true
	}

	// Suppress automatic redirects to prevent SSRF/allowlist redirect bypass.
	client := &http.Client{
		Transport: p.transport,
		Timeout:   30 * time.Second,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	resp, err := client.Do(outReq)
	if err != nil {
		reason := err.Error()
		p.emit(DecisionEvent{
			SessionID:  sessionID,
			Method:     r.Method,
			Host:       host,
			Port:       port,
			Path:       path,
			Decision:   "deny",
			RuleID:     rule.ID,
			Reason:     reason,
			AuthStrip:  authStripped,
			AuthInject: authInjected,
		})
		writeBlocked(w, host, reason)
		return
	}
	defer resp.Body.Close()

	p.emit(DecisionEvent{
		SessionID:  sessionID,
		Method:     r.Method,
		Host:       host,
		Port:       port,
		Path:       path,
		Decision:   "allow",
		RuleID:     rule.ID,
		Reason:     "matched capability rule",
		AuthStrip:  authStripped,
		AuthInject: authInjected,
	})

	isSSE := strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "text/event-stream")
	if isSSE {
		if srw, ok := w.(*bufferedResponseWriter); ok {
			srw.streamSSE(resp)
			return
		}
		for k, vals := range resp.Header {
			for _, v := range vals {
				w.Header().Add(k, v)
			}
		}
		w.WriteHeader(resp.StatusCode)
		flusher, canFlush := w.(http.Flusher)
		buf := make([]byte, 4096)
		for {
			n, readErr := resp.Body.Read(buf)
			if n > 0 {
				if _, writeErr := w.Write(buf[:n]); writeErr != nil {
					return
				}
				if canFlush {
					flusher.Flush()
				}
			}
			if readErr != nil {
				return
			}
		}
	}

	for k, vals := range resp.Header {
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, io.LimitReader(resp.Body, maxProxyBodyBytes))
}

type bufferedResponseWriter struct {
	conn      net.Conn
	header    http.Header
	code      int
	buf       bytes.Buffer
	wrote     bool
	truncated bool
	streamed  bool
}

func newBufferedResponseWriter(conn net.Conn) *bufferedResponseWriter {
	return &bufferedResponseWriter{
		conn:   conn,
		header: make(http.Header),
		code:   http.StatusOK,
	}
}

func (b *bufferedResponseWriter) Header() http.Header { return b.header }

func (b *bufferedResponseWriter) WriteHeader(statusCode int) {
	b.code = statusCode
	b.wrote = true
}

func (b *bufferedResponseWriter) Write(p []byte) (int, error) {
	if !b.wrote {
		b.wrote = true
	}
	remaining := int(maxProxyBodyBytes) - b.buf.Len()
	if remaining <= 0 {
		b.truncated = true
		return len(p), nil
	}
	if len(p) > remaining {
		b.truncated = true
		return b.buf.Write(p[:remaining])
	}
	return b.buf.Write(p)
}

func (b *bufferedResponseWriter) streamSSE(resp *http.Response) {
	b.streamed = true
	statusText := http.StatusText(resp.StatusCode)
	if statusText == "" {
		statusText = "Status"
	}
	var head bytes.Buffer
	fmt.Fprintf(&head, "HTTP/1.1 %d %s\r\n", resp.StatusCode, statusText)
	hdr := resp.Header.Clone()
	hdr.Del("Content-Length")
	hdr.Del("Transfer-Encoding")
	hdr.Set("Transfer-Encoding", "chunked")
	hdr.Set("Cache-Control", "no-cache")
	hdr.Set("Connection", "close")
	for k, vals := range hdr {
		for _, v := range vals {
			fmt.Fprintf(&head, "%s: %s\r\n", k, v)
		}
	}
	head.WriteString("\r\n")
	if _, err := b.conn.Write(head.Bytes()); err != nil {
		return
	}
	buf := make([]byte, 4096)
	var total int64
	for total < maxProxyBodyBytes {
		_ = b.conn.SetDeadline(time.Now().Add(60 * time.Second))
		n, err := resp.Body.Read(buf)
		if n > 0 {
			total += int64(n)
			if _, wErr := fmt.Fprintf(b.conn, "%x\r\n", n); wErr != nil {
				return
			}
			if _, wErr := b.conn.Write(buf[:n]); wErr != nil {
				return
			}
			if _, wErr := io.WriteString(b.conn, "\r\n"); wErr != nil {
				return
			}
		}
		if err != nil {
			break
		}
	}
	_, _ = io.WriteString(b.conn, "0\r\n\r\n")
}

func (b *bufferedResponseWriter) flush() {
	if b.streamed {
		return
	}
	body := b.buf.Bytes()
	statusText := http.StatusText(b.code)
	if statusText == "" {
		statusText = "Status"
	}
	var out bytes.Buffer
	fmt.Fprintf(&out, "HTTP/1.1 %d %s\r\n", b.code, statusText)
	b.header.Del("Content-Length")
	b.header.Del("Transfer-Encoding")
	b.header.Set("Content-Length", fmt.Sprintf("%d", len(body)))
	b.header.Set("Connection", "close")
	for k, vals := range b.header {
		for _, v := range vals {
			fmt.Fprintf(&out, "%s: %s\r\n", k, v)
		}
	}
	out.WriteString("\r\n")
	_, _ = b.conn.Write(out.Bytes())
	if len(body) > 0 {
		_, _ = b.conn.Write(body)
	}
}
