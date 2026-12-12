package proxy

// WebSocket relay. Only in blocklist (Browse) mode: the handshake request is policy
// checked like any other request, but the frames that follow are NOT scanned, so every
// other mode refuses the upgrade (an agent must not get an unscanned channel).

import (
	"bytes"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/nareyko/denyout/internal/policy"
)

const (
	// reasonWebSocketRelay marks the audit event written when a relay opens.
	reasonWebSocketRelay = "websocket_uninspected"
	upgradeRefusedMsg    = "DenyOut does not relay this WebSocket: frames cannot be scanned (relayed only in Browse mode)\n"
)

var (
	// relayIdle closes a relay when no byte moved in either direction for this long.
	relayIdle = 10 * time.Minute
	// relayLinger is how long the other direction may finish after one side closed.
	relayLinger = 5 * time.Second
)

// isWebSocketUpgrade reports whether any Upgrade token names websocket.
func isWebSocketUpgrade(h http.Header) bool {
	for _, v := range h.Values("Upgrade") {
		for _, tok := range strings.Split(v, ",") {
			name, _, _ := strings.Cut(strings.TrimSpace(tok), "/")
			if strings.EqualFold(name, "websocket") {
				return true
			}
		}
	}
	return false
}

// mayRelayWebSocket is true for a body-less GET handshake in blocklist mode. A body is
// refused because GET bodies are not scanned.
func (s *Server) mayRelayWebSocket(req *http.Request) bool {
	return s.cfg.Engine.Cfg.Mode == "blocklist" &&
		req.Method == http.MethodGet && req.ProtoAtLeast(1, 1) &&
		req.ContentLength == 0 && len(req.TransferEncoding) == 0
}

// logRelay records that an uninspected channel was opened.
func (s *Server) logRelay(rv policy.RequestView, start time.Time) {
	s.logDecision(rv, policy.Decision{Verdict: "allow", Reasons: []string{reasonWebSocketRelay}}, start)
}

// writeSwitching sends the upstream's 101 to the client. Response.Write is not used: it
// can add framing headers that do not belong on a protocol switch.
func writeSwitching(w io.Writer, resp *http.Response) error {
	var b bytes.Buffer
	b.WriteString("HTTP/1.1 101 Switching Protocols\r\n")
	_ = resp.Header.Write(&b)
	b.WriteString("\r\n")
	_, err := w.Write(b.Bytes())
	return err
}

// liftIdle removes the per-operation idle limit: a relay has its own, shared by both
// directions, so a one-way stream is not cut because the other side is quiet.
func liftIdle(c *idleConn) {
	c.SetIdle(0)
	_ = c.SetDeadline(time.Time{})
}

// relaySide is one end of a relay.
type relaySide struct {
	r         io.Reader // must include bytes already buffered while parsing HTTP
	w         io.Writer
	halfClose func() // tell the peer no more data follows; may be nil
	close     func() // close the socket; unblocks r and w
}

// relay copies both ways until either side closes, the relay is idle for relayIdle, or
// the server is closed. It returns only when both copy goroutines have ended.
func (s *Server) relay(a, b relaySide) {
	var once sync.Once
	closeBoth := func() { once.Do(func() { a.close(); b.close() }) }
	defer closeBoth()
	untrack, ok := s.trackRelay(closeBoth)
	if !ok {
		return
	}
	defer untrack()

	idle := time.AfterFunc(s.relayIdle, closeBoth)
	defer idle.Stop()
	done := make(chan struct{}, 2)
	pipe := func(dst, src relaySide) {
		_, _ = io.Copy(&activityWriter{w: dst.w, idle: idle, d: s.relayIdle}, src.r)
		if dst.halfClose != nil {
			dst.halfClose()
		}
		done <- struct{}{}
	}
	go pipe(b, a)
	go pipe(a, b)
	<-done
	// The closing handshake may still be on its way back; do not wait for it forever.
	linger := time.AfterFunc(s.relayLinger, closeBoth)
	defer linger.Stop()
	<-done
}

// activityWriter restarts the idle timer whenever bytes get through.
type activityWriter struct {
	w    io.Writer
	idle *time.Timer
	d    time.Duration
}

func (a *activityWriter) Write(p []byte) (int, error) {
	n, err := a.w.Write(p)
	if n > 0 {
		a.idle.Reset(a.d)
	}
	return n, err
}

// maxRelays bounds the open relays, so one program cannot use up the proxy's file
// descriptors and take the web down with it.
const maxRelays = 256

// trackRelay registers a relay so Close can end it (hijacked and transparent connections
// are invisible to http.Server.Shutdown). ok is false once the server is closing.
func (s *Server) trackRelay(closeFn func()) (untrack func(), ok bool) {
	s.relayMu.Lock()
	defer s.relayMu.Unlock()
	if s.relaysClosed || len(s.relays) >= maxRelays {
		return nil, false
	}
	if s.relays == nil {
		s.relays = map[*func()]struct{}{}
	}
	key := &closeFn
	s.relays[key] = struct{}{}
	return func() {
		s.relayMu.Lock()
		delete(s.relays, key)
		s.relayMu.Unlock()
	}, true
}

func (s *Server) closeRelays() {
	s.relayMu.Lock()
	defer s.relayMu.Unlock()
	s.relaysClosed = true
	for closeFn := range s.relays {
		(*closeFn)()
	}
}
