package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"github.com/nareyko/denyout/internal/inspect"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nareyko/denyout/internal/audit"
	"github.com/nareyko/denyout/internal/policy"
	"github.com/nareyko/denyout/internal/secrets"
)

// TLSMode is intercept or passthrough.
type TLSMode string

const (
	TLSIntercept   TLSMode = "intercept"
	TLSPassthrough TLSMode = "passthrough"
)

// DenyHook is called after a deny decision.
// redactedURL is secrets.RedactURL of the request when known (may be empty).
type DenyHook func(host string, reasons []string, redactedURL string)

// Config for the local proxy.
type Config struct {
	Engine     *policy.Engine
	Audit      *audit.Sink
	SessionID  string
	PolicyHash string
	Version    string
	// NoInspect are exact host names whose TLS is passed through without scanning.
	NoInspect  []string
	TLSMode    TLSMode
	CA         *SessionCA
	ListenHost string // default 127.0.0.1
	ListenPort int    // 0 = ephemeral
	// Listener and Listener6, when set, are already listening and are used instead of
	// ListenHost/ListenPort (Listener6 may be nil).
	Listener           net.Listener
	Listener6          net.Listener
	OnDeny             DenyHook
	Transparent        bool   // accept redirected raw TCP (SNI/Host), not only HTTP-proxy protocol
	PolicyProfile      string // agent | browse (audit attribution)
	Process            string // best-effort client label
	InsecureSkipVerify bool   // lab dogfood: trust self-signed origins
}

// Server is the HTTP proxy.
type Server struct {
	cfg     Config
	ln      net.Listener
	ln6     net.Listener // transparent mode: ::1 twin so nft IPv6 redirects land somewhere
	httpSrv *http.Server
	mu      sync.Mutex
	closed  bool

	relayMu      sync.Mutex // open WebSocket relays (see websocket.go)
	relays       map[*func()]struct{}
	relaysClosed bool
	relayIdle    time.Duration // fixed at Start
	relayLinger  time.Duration
}

// Start listens and serves in the background.
func Start(ctx context.Context, cfg Config) (*Server, error) {
	if cfg.ListenHost == "" {
		cfg.ListenHost = "127.0.0.1"
	}
	if cfg.TLSMode == "" {
		cfg.TLSMode = TLSIntercept
	}
	ln := cfg.Listener
	if ln == nil {
		var err error
		ln, err = net.Listen("tcp", fmt.Sprintf("%s:%d", cfg.ListenHost, cfg.ListenPort))
		if err != nil {
			return nil, err
		}
	}
	s := &Server{cfg: cfg, ln: ln, relayIdle: relayIdle, relayLinger: relayLinger}
	s.httpSrv = &http.Server{
		Handler:           s,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}
	if cfg.Transparent {
		go s.serveTransparentOn(ln)
		// nft redirects IPv6 80/443 to ::1:<port>; without this listener IPv6 web traffic
		// is refused (or, worse, users disable the v6 rules). Best-effort: v6 may be off.
		if cfg.Listener6 != nil {
			s.ln6 = cfg.Listener6
			go s.serveTransparentOn(cfg.Listener6)
		} else if cfg.Listener == nil && cfg.ListenHost == "127.0.0.1" {
			if ln6, err6 := net.Listen("tcp", fmt.Sprintf("[::1]:%d", ln.Addr().(*net.TCPAddr).Port)); err6 == nil {
				s.ln6 = ln6
				go s.serveTransparentOn(ln6)
			}
		}
	} else {
		go func() {
			_ = s.httpSrv.Serve(ln)
		}()
	}
	go func() {
		<-ctx.Done()
		_ = s.Close()
	}()
	return s, nil
}

// Addr returns the bound address (host:port).
func (s *Server) Addr() string {
	return s.ln.Addr().String()
}

// Port returns the TCP port.
func (s *Server) Port() int {
	return s.ln.Addr().(*net.TCPAddr).Port
}

// Close shuts down the proxy.
func (s *Server) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	s.closeRelays()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if s.httpSrv != nil && !s.cfg.Transparent {
		_ = s.httpSrv.Shutdown(ctx)
	}
	if s.ln6 != nil {
		_ = s.ln6.Close()
	}
	return s.ln.Close()
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		s.handleCONNECT(w, r)
		return
	}
	s.handleHTTP(w, r)
}

// parseConnectTarget splits a CONNECT authority into host and port. A missing
// port defaults to 443; ok is false for a non-numeric or out-of-range port
// (no uint16 wraparound: 65616 must not become 80).
func parseConnectTarget(authority string) (host, port string, portN int, ok bool) {
	host, port, err := net.SplitHostPort(authority)
	if err != nil {
		host = authority
		port = "443"
	}
	portN, perr := strconv.Atoi(port)
	if perr != nil || portN < 1 || portN > 65535 {
		return "", "", 0, false
	}
	return host, port, portN, true
}

// decideConnect is the L1 policy decision for a CONNECT (host / IP / deny list).
// A DNS failure denies unless the engine config explicitly disables that.
func (s *Server) decideConnect(host string, portN int, ips []net.IP, resolveErr error) (policy.RequestView, policy.Decision) {
	rv := policy.RequestView{
		SessionID:  s.cfg.SessionID,
		DestHost:   host,
		DestPort:   uint16(portN),
		DestIPs:    ips,
		Protocol:   "https",
		ServerName: host,
		Method:     http.MethodConnect,
		Inspection: string(s.cfg.TLSMode),
		RawURL:     "https://" + host + "/",
	}
	d := s.cfg.Engine.Evaluate(rv)
	if resolveErr != nil && d.Verdict != "deny" {
		// Engine may not have Resolve set; enforce DNS failure here if configured.
		denyDNS := true
		if s.cfg.Engine.Cfg.DenyOnDNSFailure != nil {
			denyDNS = *s.cfg.Engine.Cfg.DenyOnDNSFailure
		}
		if denyDNS {
			d = policy.Decision{Verdict: "deny", Reasons: []string{policy.ReasonDNSFailure}}
		}
	}
	return rv, d
}

func (s *Server) handleCONNECT(w http.ResponseWriter, r *http.Request) {
	host, port, portN, ok := parseConnectTarget(r.Host)
	if !ok {
		http.Error(w, "bad port", http.StatusBadRequest)
		return
	}

	start := time.Now()
	ips, resolveErr := lookupIPs(host)
	rv, d := s.decideConnect(host, portN, ips, resolveErr)
	if d.Verdict == "deny" {
		s.logDecision(rv, d, start)
		http.Error(w, redactDenyMsg(d), http.StatusForbidden)
		return
	}

	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijack unsupported", http.StatusInternalServerError)
		return
	}
	clientConn, bufrw, err := hj.Hijack()
	if err != nil {
		return
	}
	_, _ = bufrw.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n")
	_ = bufrw.Flush()
	// A client may send its ClientHello before reading the 200: net/http left those bytes
	// in the hijack buffer, so read through it.
	if bufrw.Reader.Buffered() > 0 {
		clientConn = &prefixConn{r: bufrw.Reader, Conn: clientConn}
	}

	if s.useTLSPassthrough(host) {
		rv.Inspection = "passthrough"
		if err := s.tunnel(clientConn, host, port, ips, s.cfg.Engine.Cfg.AllowPrivate); err != nil {
			s.logPassthroughError(rv, err, start)
			return
		}
		s.logDecision(rv, d, start)
		return
	}
	s.serveIntercept(clientConn, rv, host, portN, func() []net.IP { return ips }, start)
}

// serveIntercept terminates the client's TLS with a per-host leaf and serves its requests
// through roundTripIntercept until the client or server closes. It is shared by the CONNECT
// path and the transparent (nft redirect) path. ipsFn resolves the destination IPs; the
// transparent path calls it after the handshake so a slow resolver cannot delay ServerHello.
func (s *Server) serveIntercept(conn net.Conn, rv policy.RequestView, host string, portN int, ipsFn func() []net.IP, start time.Time) {
	if s.cfg.CA == nil {
		_ = conn.Close()
		return
	}
	leaf, err := s.cfg.CA.Leaf(host)
	if err != nil {
		s.logMitmError(rv, "mitm_leaf_error", start)
		_ = conn.Close()
		return
	}
	ic := newIdleConn(conn, clientRequestIdle)
	heard := &tailConn{Conn: ic}
	tlsClient := tls.Server(heard, &tls.Config{
		Certificates: []tls.Certificate{leaf},
		MinVersion:   tls.VersionTLS12,
	})
	_ = ic.SetDeadline(time.Now().Add(15 * time.Second)) // slowloris: bound the handshake
	if err := tlsClient.Handshake(); err != nil {
		reasons := []string{"mitm_handshake_failed"}
		if clientRejectedCert(err, heard.tail) {
			reasons = append(reasons, ReasonCertRejected)
		}
		rv.Inspection = "intercept"
		s.logDecision(rv, policy.Decision{Verdict: "error", Reasons: reasons}, start)
		_ = tlsClient.Close()
		return
	}
	heard.tail = nil
	_ = ic.SetDeadline(time.Time{})
	defer tlsClient.Close()

	ips := ipsFn()
	br := bufio.NewReader(tlsClient)
	if peek, perr := br.Peek(24); perr == nil && isHTTP2ClientPreface(peek) {
		// HTTP/2 after interception is not supported (clients that speak only h2).
		s.logMitmError(rv, "mitm_http2_unsupported", start)
		return
	}
	for {
		// Waiting for the next request: long idle allowed. Once it started, the client has to
		// keep moving (headers, then body) or the connection is dropped.
		ic.SetIdle(clientRequestIdle)
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		ic.SetIdle(clientBodyIdle)
		if !hostHeaderMatches(req.Host, host) {
			// Domain fronting: policy was evaluated for the CONNECT/SNI host, so a
			// different Host header would reach a host that was never checked.
			_ = misdirectedResponse().Write(tlsClient)
			drainRequestBody(ic, req)
			return
		}
		down := downstream{br: br, ic: ic}
		if !s.roundTripIntercept(tlsClient, down, req, host, portN, ips, start) || req.Close {
			drainRequestBody(ic, req)
			return
		}
	}
}

// misdirectedResponse is the 421 sent when a Host header differs from the tunnel host.
func misdirectedResponse() *http.Response {
	return &http.Response{StatusCode: http.StatusMisdirectedRequest, ProtoMajor: 1, ProtoMinor: 1,
		Header: make(http.Header), Body: io.NopCloser(strings.NewReader("host header does not match tunnel host\n"))}
}

// downstream is what a WebSocket relay needs of an intercepted client connection beyond
// its writer: the buffered reader and the idle-limited socket below TLS.
type downstream struct {
	br *bufio.Reader
	ic *idleConn
}

// roundTripIntercept handles one request on an intercepted connection. It returns
// true only when a complete upstream response was relayed and the client
// connection can serve another request. Every deny or error path returns false:
// the caller then closes the connection, so a client that waits for the end of a
// "Connection: close" body is released instead of hanging until its own timeout.
func (s *Server) roundTripIntercept(client *tls.Conn, down downstream, req *http.Request, host string, port int, ips []net.IP, start time.Time) bool {
	rawURL := "https://" + host
	if port != 443 {
		rawURL = fmt.Sprintf("https://%s:%d", host, port)
	}
	rawURL += req.URL.RequestURI()

	// Clients (curl for bodies over 1 MiB) send "Expect: 100-continue" and wait for an
	// interim 100 before sending the body. The body is needed for scanning, so answer it
	// here and do not forward the expectation: the upstream's own interim 100 would
	// otherwise be relayed to the client as if it were the final response.
	if strings.EqualFold(strings.TrimSpace(req.Header.Get("Expect")), "100-continue") {
		req.Header.Del("Expect")
		if _, err := io.WriteString(client, "HTTP/1.1 100 Continue\r\n\r\n"); err != nil {
			return false
		}
	}

	bodyMax := 65536
	if s.cfg.Engine != nil && s.cfg.Engine.Cfg != nil {
		bodyMax = s.cfg.Engine.Cfg.BodyScanMaxBytesOrDefault()
	}
	rv := policy.RequestView{
		SessionID:  s.cfg.SessionID,
		DestHost:   host,
		DestPort:   uint16(port),
		DestIPs:    ips,
		Protocol:   "https",
		ServerName: host,
		Method:     req.Method,
		Path:       req.URL.Path,
		RawQuery:   req.URL.RawQuery,
		RawURL:     rawURL,
		Inspection: "intercept",
		Headers:    req.Header,
		BodyPrefix: inspect.BodyView(req, bodyMax),
	}
	d := s.cfg.Engine.Evaluate(rv)
	s.logDecision(rv, d, start)
	if d.Verdict == "deny" {
		writeSimple(client, http.StatusForbidden, redactDenyMsg(d)+"\n")
		return false
	}
	// A WebSocket is relayed only in blocklist mode. Elsewhere say so instead of answering
	// 101 and then parsing frames as HTTP (a silently dead connection).
	websocket := isWebSocketUpgrade(req.Header)
	if websocket && !s.mayRelayWebSocket(req) {
		s.logMitmError(rv, "mitm_upgrade_unsupported", start)
		writeSimple(client, http.StatusNotImplemented, upgradeRefusedMsg)
		return false
	}

	ip, err := safeDialIP(host, ips, s.cfg.Engine.Cfg.AllowPrivate)
	if err != nil {
		reason := policy.ReasonUnsafeIP
		if err == errDNSFailure {
			reason = policy.ReasonDNSFailure
		}
		deny := policy.Decision{Verdict: "deny", Reasons: []string{reason}}
		rv.DestIPs = ips
		s.logDecision(rv, deny, start)
		writeSimple(client, http.StatusForbidden, redactDenyMsg(deny)+"\n")
		return false
	}
	addr := net.JoinHostPort(ip.String(), fmt.Sprintf("%d", port))
	raw, err := s.dialTCP(addr, 15*time.Second)
	if err != nil {
		writeSimple(client, http.StatusBadGateway, "upstream dial failed\n")
		return false
	}
	rawIdle := newIdleConn(raw, upstreamIdle)
	up := tls.Client(rawIdle, &tls.Config{
		ServerName:         host,
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: s.cfg.InsecureSkipVerify,
	})
	_ = rawIdle.SetDeadline(time.Now().Add(15 * time.Second))
	if err := up.Handshake(); err != nil {
		_ = raw.Close()
		return false
	}
	_ = rawIdle.SetDeadline(time.Time{})
	defer up.Close()

	outReq := req.Clone(context.Background())
	outReq.URL = &url.URL{Scheme: "https", Host: host, Path: req.URL.Path, RawQuery: req.URL.RawQuery}
	outReq.RequestURI = ""
	// Request.Write closes the body, and closing a server-side body reads the rest of it.
	// When the upstream answers early (401/413) that would pull the whole upload through the
	// proxy and bypass maxDrainBytes. A no-op Close leaves the leftover to drainRequestBody.
	if outReq.Body != nil && outReq.Body != http.NoBody {
		outReq.Body = io.NopCloser(outReq.Body)
	}
	// Read the response while the request is still being written: an upstream may answer
	// (401, 413) before it has consumed a large body and then close. Writing first and
	// reading after would fail on the write and lose that answer (seen on macOS/Windows,
	// where the resulting RST also discards unread data).
	type upResult struct {
		resp *http.Response
		buf  *bufio.Reader // may hold bytes that followed a 101
		err  error
	}
	respCh := make(chan upResult, 1)
	go func() {
		upBuf := bufio.NewReader(up)
		r, rerr := http.ReadResponse(upBuf, outReq)
		for rerr == nil && r.StatusCode >= 100 && r.StatusCode < 200 && r.StatusCode != http.StatusSwitchingProtocols {
			r, rerr = http.ReadResponse(upBuf, outReq) // interim (100/103): the final response follows
		}
		respCh <- upResult{r, upBuf, rerr}
	}()
	werr := outReq.Write(up)
	if werr != nil {
		// The upstream may have answered and closed; a stalled or vanished client must not
		// keep this goroutine waiting for more.
		_ = up.SetReadDeadline(time.Now().Add(earlyAnswerWait))
	}
	res := <-respCh
	if res.err != nil {
		return false
	}
	// The short read bound above was for finding an early answer; the body may be slow.
	_ = up.SetReadDeadline(time.Time{})
	upResp := res.resp
	defer upResp.Body.Close()
	if websocket && upResp.StatusCode == http.StatusSwitchingProtocols {
		if !isWebSocketUpgrade(upResp.Header) {
			writeSimple(client, http.StatusBadGateway, "upstream switched to an unexpected protocol\n")
			return false
		}
		s.logRelay(rv, start)
		if writeSwitching(client, upResp) != nil {
			return false
		}
		liftIdle(down.ic)
		liftIdle(rawIdle)
		s.relay(
			relaySide{r: down.br, w: client, halfClose: func() { _ = client.CloseWrite() }, close: func() { _ = down.ic.Close() }},
			relaySide{r: res.buf, w: up, halfClose: func() { _ = up.CloseWrite() }, close: func() { _ = raw.Close() }},
		)
		return false
	}
	s.stripDeniedRedirect(upResp, start)
	_ = upResp.Write(client)
	// The connection can serve another request only if the response was length-delimited
	// and the upstream did not ask to close. An EOF-delimited body (HTTP/1.0, or 1.1 with
	// neither Content-Length nor chunked) ends only when the connection closes: keeping it
	// open leaves the client waiting for an EOF that never comes. An early answer (the
	// upstream replied before the whole request body was sent) leaves unread body bytes.
	return werr == nil && !upResp.Close && upResp.StatusCode != http.StatusSwitchingProtocols && !eofDelimited(req, upResp)
}

// eofDelimited reports whether the response body ends only when the connection closes.
func eofDelimited(req *http.Request, resp *http.Response) bool {
	if req.Method == http.MethodHead || resp.StatusCode/100 == 1 ||
		resp.StatusCode == http.StatusNoContent || resp.StatusCode == http.StatusNotModified {
		return false
	}
	return resp.ContentLength < 0 && len(resp.TransferEncoding) == 0
}

// earlyAnswerWait is how long to look for an upstream answer after writing the request failed.
const earlyAnswerWait = 2 * time.Second

// maxDrainBytes bounds how much of an unread request body is consumed before an
// intercepted connection is closed.
const maxDrainBytes = 8 << 20

// drainRequestBody reads (a bounded amount of) the body the client is still sending
// before the connection is closed. Closing a socket with unread data makes the kernel
// send RST, and the client can then lose the 403 it was just sent. The deadline keeps a
// slow sender from holding the connection.
func drainRequestBody(conn net.Conn, req *http.Request) {
	if req == nil || req.Body == nil || req.Body == http.NoBody {
		return
	}
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	_, _ = io.CopyN(io.Discard, req.Body, maxDrainBytes)
}

// stripDeniedRedirect re-evaluates absolute Location hosts (open-redirect / EchoLeak class).
// Relative Locations are left alone. Denied destinations lose Location so clients cannot follow.
func (s *Server) stripDeniedRedirect(resp *http.Response, start time.Time) {
	if resp == nil || s.cfg.Engine == nil {
		return
	}
	loc := resp.Header.Get("Location")
	if loc == "" {
		return
	}
	scheme := "https"
	if resp.Request != nil && resp.Request.URL != nil && resp.Request.URL.Scheme != "" {
		scheme = resp.Request.URL.Scheme
	}
	u, ok := redirectTarget(loc, scheme)
	if !ok {
		return
	}
	d, err := s.cfg.Engine.EvaluateURL(u.String())
	if err != nil {
		d = policy.Decision{Verdict: "deny", Reasons: []string{"dns_failure"}}
	}
	rv := policy.RequestView{
		SessionID:  s.cfg.SessionID,
		DestHost:   u.Hostname(),
		DestPort:   443,
		Protocol:   u.Scheme,
		Method:     "GET",
		Path:       u.Path,
		RawQuery:   u.RawQuery,
		RawURL:     u.String(),
		Inspection: "redirect",
	}
	if p := u.Port(); p != "" {
		fmt.Sscanf(p, "%d", &rv.DestPort)
	} else if u.Scheme == "http" {
		rv.DestPort = 80
	}
	s.logDecision(rv, d, start)
	if d.Verdict == "deny" {
		resp.Header.Del("Location")
		resp.Header.Set("X-DenyOut-Redirect", "stripped")
	}
}

// redirectTarget returns the absolute URL a client would follow for a Location value, or
// ok=false when it stays on the same origin (relative path). Protocol-relative ("//host/x")
// and browser-normalised forms ("/\\host", tabs/newlines inside the value) are cross-host.
func redirectTarget(loc, baseScheme string) (*url.URL, bool) {
	clean := strings.Map(func(r rune) rune {
		if r == '\t' || r == '\r' || r == '\n' {
			return -1
		}
		return r
	}, strings.TrimSpace(loc))
	// Browsers treat backslashes like slashes in the authority position.
	if strings.HasPrefix(clean, "/\\") || strings.HasPrefix(clean, "\\") {
		clean = "//" + strings.TrimLeft(clean, "/\\")
	}
	u, err := url.Parse(clean)
	if err != nil || u.Hostname() == "" {
		return nil, false
	}
	if !u.IsAbs() {
		if !strings.HasPrefix(clean, "//") {
			return nil, false
		}
		u.Scheme = baseScheme
	}
	return u, true
}

func (s *Server) handleHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	u := r.URL
	host := u.Hostname()
	if host == "" {
		host = r.Host
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
	}
	port := 80
	if p := u.Port(); p != "" {
		fmt.Sscanf(p, "%d", &port)
	}
	ips, _ := lookupIPs(host)
	raw := u.String()
	if !u.IsAbs() {
		raw = "http://" + r.Host + r.URL.RequestURI()
	}
	bodyMax := 65536
	if s.cfg.Engine != nil && s.cfg.Engine.Cfg != nil {
		bodyMax = s.cfg.Engine.Cfg.BodyScanMaxBytesOrDefault()
	}
	rv := policy.RequestView{
		SessionID:  s.cfg.SessionID,
		DestHost:   host,
		DestPort:   uint16(port),
		DestIPs:    ips,
		Protocol:   "http",
		Method:     r.Method,
		Path:       u.Path,
		RawQuery:   u.RawQuery,
		RawURL:     raw,
		Inspection: "cleartext",
		Headers:    r.Header,
		BodyPrefix: inspect.BodyView(r, bodyMax),
	}
	d := s.cfg.Engine.Evaluate(rv)
	s.logDecision(rv, d, start)
	if d.Verdict == "deny" {
		http.Error(w, redactDenyMsg(d), http.StatusForbidden)
		return
	}
	websocket := isWebSocketUpgrade(r.Header)
	if websocket && (u.Scheme != "http" || !s.mayRelayWebSocket(r)) {
		s.logUpgradeRefused(rv, start)
		w.Header().Set("Connection", "close")
		http.Error(w, upgradeRefusedMsg, http.StatusNotImplemented)
		return
	}
	// Pin the dial to the IPs that were just validated (no second DNS lookup, no
	// HTTP(S)_PROXY from the environment): closes DNS-rebinding SSRF.
	allowPrivate := s.cfg.Engine.Cfg.AllowPrivate
	var upConn net.Conn // the dialled socket, for half-closing a WebSocket relay
	transport := &http.Transport{
		Proxy:             nil,
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			ip, err := safeDialIP(host, ips, allowPrivate)
			if err != nil {
				return nil, err
			}
			_, p, _ := net.SplitHostPort(addr)
			c, err := s.dialTCP(net.JoinHostPort(ip.String(), p), 15*time.Second)
			upConn = c
			return c, err
		},
		ResponseHeaderTimeout: 60 * time.Second,
	}
	defer transport.CloseIdleConnections()
	r.RequestURI = ""
	// Hop-by-hop proxy headers must not leak upstream.
	r.Header.Del("Proxy-Authorization")
	r.Header.Del("Proxy-Connection")
	resp, err := transport.RoundTrip(r)
	if err != nil {
		http.Error(w, "upstream error", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusSwitchingProtocols {
		if !websocket || !isWebSocketUpgrade(resp.Header) {
			http.Error(w, "upstream switched to an unexpected protocol", http.StatusBadGateway)
			return
		}
		s.relayHijacked(w, resp, upConn, rv, start)
		return
	}
	s.stripDeniedRedirect(resp, start)
	for k, vv := range resp.Header {
		for _, v := range vv {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

// relayHijacked takes over the client connection of a proxy-protocol request whose
// upstream answered 101.
func (s *Server) relayHijacked(w http.ResponseWriter, resp *http.Response, upConn net.Conn, rv policy.RequestView, start time.Time) {
	up, ok := resp.Body.(io.ReadWriteCloser)
	hj, hok := w.(http.Hijacker)
	if !ok || !hok {
		http.Error(w, "upgrade unsupported", http.StatusBadGateway)
		return
	}
	conn, bufrw, err := hj.Hijack()
	if err != nil {
		return
	}
	defer conn.Close()
	s.logRelay(rv, start)
	if writeSwitching(conn, resp) != nil {
		return
	}
	// Bytes the client sent right after the handshake are still in the server's buffer.
	early := io.LimitReader(bufrw.Reader, int64(bufrw.Reader.Buffered()))
	s.relay(
		relaySide{r: io.MultiReader(early, conn), w: conn, halfClose: func() { closeWrite(conn) }, close: func() { _ = conn.Close() }},
		relaySide{r: up, w: up, halfClose: func() { closeWrite(upConn) }, close: func() { _ = up.Close() }},
	)
}

func (s *Server) tunnel(client net.Conn, host, port string, ips []net.IP, allowPrivate bool) error {
	defer client.Close()
	ip, err := safeDialIP(host, ips, allowPrivate)
	if err != nil {
		return fmt.Errorf("passthrough_dial_ip: %w", err)
	}
	addr := net.JoinHostPort(ip.String(), port)
	up, err := s.dialTCP(addr, 15*time.Second)
	if err != nil {
		return fmt.Errorf("passthrough_dial_tcp: %w", err)
	}
	defer up.Close()
	return relayBidirectional(client, up)
}

// relayBidirectional copies both directions and waits for both to finish.
// Closing one side only half-closes the peer writer so HTTP/2 streams can drain
// (a single <-errCh + full Close used to RST Cursor/api2 early → silent agent).
func relayBidirectional(a, b net.Conn) error {
	errCh := make(chan error, 2)
	go func() {
		_, err := io.Copy(b, a)
		closeWrite(b)
		errCh <- err
	}()
	go func() {
		_, err := io.Copy(a, b)
		closeWrite(a)
		errCh <- err
	}()
	err1 := <-errCh
	err2 := <-errCh
	if err1 != nil && err1 != io.EOF {
		return err1
	}
	if err2 != nil && err2 != io.EOF {
		return err2
	}
	return nil
}

func closeWrite(c net.Conn) {
	type closer interface{ CloseWrite() error }
	if cw, ok := c.(closer); ok {
		_ = cw.CloseWrite()
	}
}

func (s *Server) useTLSPassthrough(host string) bool {
	if s.cfg.TLSMode == TLSPassthrough || s.cfg.CA == nil {
		return true
	}
	h := strings.TrimSuffix(strings.ToLower(host), ".")
	return slices.Contains(s.cfg.NoInspect, h) || TLSPassthroughHost(host)
}

func (s *Server) logMitmError(rv policy.RequestView, reason string, start time.Time) {
	rv.Inspection = "intercept"
	s.logDecision(rv, policy.Decision{Verdict: "error", Reasons: []string{reason}}, start)
}

// ReasonCertRejected marks a handshake the client ended because it does not trust the
// certificate DenyOut presented.
const ReasonCertRejected = "client_rejected_certificate"

// clientRejectedCert reports a certificate alert from the client. A connection that was
// only closed (an unused preconnect, say) does not count. tail is the last bytes the
// client sent: OpenSSL clients (Node, curl) send the alert unencrypted even under TLS
// 1.3, which the handshake reports as "bad record MAC" instead of as an alert.
func clientRejectedCert(err error, tail []byte) bool {
	msg := err.Error()
	for _, alert := range []string{"unknown certificate authority", "bad certificate", "unknown certificate"} {
		if strings.Contains(msg, "remote error: tls: "+alert) {
			return true
		}
	}
	// An alert record: type 21, version 3.x, length 2, level fatal, description.
	if len(tail) != alertRecordLen || tail[0] != 21 || tail[1] != 3 || tail[3] != 0 || tail[4] != 2 || tail[5] != 2 {
		return false
	}
	switch tail[6] {
	case 42, 46, 48: // bad_certificate, certificate_unknown, unknown_ca
		return true
	}
	return false
}

const alertRecordLen = 7

// tailConn remembers the last bytes read from the client.
type tailConn struct {
	net.Conn
	tail []byte
}

func (c *tailConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n >= alertRecordLen {
		c.tail = append(c.tail[:0], p[n-alertRecordLen:n]...)
	} else if n > 0 {
		c.tail = append(c.tail, p[:n]...)
		c.tail = c.tail[max(0, len(c.tail)-alertRecordLen):]
	}
	return n, err
}

// logUpgradeRefused is the cleartext counterpart of mitm_upgrade_unsupported.
func (s *Server) logUpgradeRefused(rv policy.RequestView, start time.Time) {
	s.logDecision(rv, policy.Decision{Verdict: "error", Reasons: []string{"upgrade_unsupported"}}, start)
}

func (s *Server) logPassthroughError(rv policy.RequestView, err error, start time.Time) {
	rv.Inspection = "passthrough"
	reason := "passthrough_tunnel_error"
	if err != nil {
		msg := err.Error()
		switch {
		case strings.Contains(msg, "passthrough_dial_ip"):
			reason = "passthrough_dial_ip"
		case strings.Contains(msg, "passthrough_dial_tcp"):
			reason = "passthrough_dial_tcp"
		}
	}
	s.logDecision(rv, policy.Decision{Verdict: "error", Reasons: []string{reason}}, start)
}

func (s *Server) logDecision(rv policy.RequestView, d policy.Decision, start time.Time) {
	red := inspect.Request{URL: rv.RawURL, Path: rv.Path, RawQuery: rv.RawQuery}.Redacted()
	redURL := red.URL
	if s.cfg.Audit == nil {
		if d.Verdict == "deny" {
			fmt.Fprintf(os.Stderr, "denyout: DENY %s reasons=%s\n", redURL, strings.Join(d.Reasons, ","))
			if s.cfg.OnDeny != nil {
				s.cfg.OnDeny(rv.DestHost, append([]string(nil), d.Reasons...), redURL)
			}
		} else if d.Verdict == "error" {
			fmt.Fprintf(os.Stderr, "denyout: MITM %s reasons=%s host=%s\n", redURL, strings.Join(d.Reasons, ","), rv.DestHost)
		}
		return
	}
	ips := make([]string, 0, len(rv.DestIPs))
	for _, ip := range rv.DestIPs {
		ips = append(ips, ip.String())
	}
	ev := audit.Event{
		SessionID:  s.cfg.SessionID,
		Verdict:    d.Verdict,
		Reasons:    d.Reasons,
		Mode:       s.cfg.Engine.Cfg.Mode,
		Inspection: rv.Inspection,
		Network: audit.Network{
			DestHost:   secrets.RedactHost(rv.DestHost),
			DestPort:   int(rv.DestPort),
			DestIPs:    ips,
			Protocol:   rv.Protocol,
			ServerName: secrets.RedactHost(rv.ServerName),
		},
		HTTP: &audit.HTTPInfo{
			Method:        rv.Method,
			Path:          red.Path,
			QueryRedacted: red.Query,
		},
		Detectors:      d.Detectors,
		LatencyMS:      time.Since(start).Milliseconds(),
		PolicyHash:     s.cfg.PolicyHash,
		DenyOutVersion: s.cfg.Version,
		WouldDeny:      d.WouldDeny,
		PolicyProfile:  s.cfg.PolicyProfile,
		Process:        s.cfg.Process,
	}
	_ = s.cfg.Audit.Log(ev)
	if d.Verdict == "deny" {
		fmt.Fprintf(os.Stderr, "denyout: DENY host=%s reasons=%s\n", secrets.RedactHost(rv.DestHost), strings.Join(d.Reasons, ","))
		if s.cfg.OnDeny != nil {
			s.cfg.OnDeny(rv.DestHost, append([]string(nil), d.Reasons...), redURL)
		}
	}
}

func redactDenyMsg(d policy.Decision) string {
	b, _ := json.Marshal(map[string]any{
		"verdict": "deny",
		"reasons": d.Reasons,
	})
	return string(b)
}

func lookupIPs(host string) ([]net.IP, error) {
	if ip := net.ParseIP(host); ip != nil {
		return []net.IP{ip}, nil
	}
	addrs, err := net.LookupIP(host)
	return addrs, err
}

var (
	errDNSFailure = fmt.Errorf("dns failure")
	errUnsafeIP   = fmt.Errorf("unsafe ip")
)

// safeDialIP picks a dial address only after every candidate IP passes UnsafeIP.
// Never falls back to dialing by hostname (avoids a second DNS lookup without SSRF check).
func safeDialIP(host string, ips []net.IP, allowPrivate bool) (net.IP, error) {
	if len(ips) == 0 {
		var err error
		ips, err = lookupIPs(host)
		if err != nil || len(ips) == 0 {
			return nil, errDNSFailure
		}
	}
	for _, ip := range ips {
		if policy.UnsafeIP(ip, allowPrivate) {
			return nil, errUnsafeIP
		}
	}
	for _, ip := range ips {
		if ip.To4() != nil {
			return ip, nil
		}
	}
	return ips[0], nil
}

// hostHeaderMatches reports whether an HTTP Host header (optionally with a port)
// names the tunnel host. An empty header (HTTP/1.0) is accepted.
func hostHeaderMatches(hdr, tunnelHost string) bool {
	if hdr == "" {
		return true
	}
	h := hdr
	if hh, _, err := net.SplitHostPort(hdr); err == nil {
		h = hh
	}
	h = strings.Trim(strings.ToLower(h), "[]")
	return strings.TrimSuffix(h, ".") == strings.TrimSuffix(strings.Trim(strings.ToLower(tunnelHost), "[]"), ".")
}
