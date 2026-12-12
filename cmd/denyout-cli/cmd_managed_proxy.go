package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/nareyko/denyout/internal/audit"
	"github.com/nareyko/denyout/internal/hostguard"
	"github.com/nareyko/denyout/internal/policy"
	"github.com/nareyko/denyout/internal/proxy"
	"github.com/nareyko/denyout/internal/settings"
	"github.com/nareyko/denyout/internal/threatlists"
)

// managedPolicy builds the engine configuration from the helper's policy.
func managedPolicy(p hostguard.Policy, now time.Time) (*policy.Config, string, error) {
	env := map[string]string{
		"DENYOUT_ALWAYS_ALLOW":   strings.Join(p.LiveAllow(now), ","),
		"DENYOUT_POLICY_PROFILE": p.Profile,
	}
	if p.AllowPrivate {
		env["DENYOUT_ALLOW_PRIVATE"] = "1"
	}
	return proxydPolicy(proxydOpts{ask: p.Ask}, func(k string) string { return env[k] })
}

// managedThreats opens the proxy's own feed cache and makes it follow the policy.
func managedThreats(p hostguard.Policy) (*threatlists.Store, error) {
	st, err := threatlists.OpenDefault()
	if err != nil {
		return nil, err
	}
	feeds := st.Status().Feeds
	for _, sub := range append(threatlists.CoreCatalog(), threatlists.AdvancedCatalog()...) {
		if want := p.FeedEnabled(sub.ID); feeds[sub.ID].Enabled != want {
			if err := st.SetEnabled(sub.ID, want); err != nil {
				return nil, err
			}
		}
	}
	if p.PollHours > 0 {
		if err := st.SetPollHours(p.PollHours); err != nil {
			return nil, err
		}
	}
	return st, nil
}

// refreshThreats fetches feeds that are due, now and then every hour.
func refreshThreats(ctx context.Context, st *threatlists.Store) {
	u := &threatlists.Updater{Store: st}
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	for {
		c, cancel := context.WithTimeout(ctx, 90*time.Second)
		u.RefreshEnabled(c, false)
		cancel()
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// startManagedProxy serves cfg on the given listeners until ctx ends.
func startManagedProxy(ctx context.Context, cfg hostguard.ManagedProxyConfig, ln4, ln6 net.Listener, threats policy.ThreatChecker, insecureUpstream bool) (*proxy.Server, *audit.Sink, error) {
	pc, profile, err := managedPolicy(cfg.Policy, time.Now())
	if err != nil {
		return nil, nil, err
	}
	ca, err := proxy.CAFromPEM([]byte(cfg.CACertPEM), []byte(cfg.CAKeyPEM))
	if err != nil {
		return nil, nil, fmt.Errorf("CA: %w", err)
	}
	sink, err := audit.Open(cfg.AuditPath, false, version)
	if err != nil {
		return nil, nil, fmt.Errorf("audit log: %w", err)
	}
	if err := sink.SetGroupReadable(); err != nil {
		fmt.Fprintf(os.Stderr, "denyout proxy: audit log permissions: %v\n", err)
	}
	eng := policy.NewEngine(pc)
	eng.Threats = threats
	eng.Resolve = func(host string) ([]net.IP, error) {
		return net.DefaultResolver.LookupIP(context.Background(), "ip", host)
	}
	raw, _ := json.Marshal(cfg.Policy)
	sum := sha256.Sum256(raw)
	srv, err := proxy.Start(ctx, proxy.Config{
		Engine:             eng,
		NoInspect:          cfg.Policy.NoInspect,
		Audit:              sink,
		SessionID:          uuid.NewString(),
		PolicyHash:         "sha256:" + hex.EncodeToString(sum[:]),
		Version:            version,
		TLSMode:            proxy.TLSIntercept,
		CA:                 ca,
		Listener:           ln4,
		Listener6:          ln6,
		Transparent:        true,
		PolicyProfile:      profile,
		Process:            "proxyd",
		InsecureSkipVerify: insecureUpstream,
	})
	if err != nil {
		_ = sink.Close()
		return nil, nil, err
	}
	return srv, sink, nil
}

// inheritedListener turns a descriptor passed by the helper into a listener.
func inheritedListener(fd uintptr, name string) (net.Listener, error) {
	f := os.NewFile(fd, name)
	if f == nil {
		return nil, fmt.Errorf("descriptor %d is not open", fd)
	}
	defer f.Close()
	return net.FileListener(f)
}

// cmdHostctlManagedProxy is the proxy process the root helper starts under the
// denyout-proxy account. It is not meant to be run by hand.
func cmdHostctlManagedProxy([]string) int {
	fail := func(err error) int { return hostctlFail("managed-proxy", err) }
	var cfg hostguard.ManagedProxyConfig
	if err := json.NewDecoder(io.LimitReader(os.Stdin, 1<<20)).Decode(&cfg); err != nil {
		return fail(fmt.Errorf("started without a configuration (it is run by the DenyOut helper): %w", err))
	}
	ln4, err := inheritedListener(hostguard.ProxyListenFD, "listen4")
	if err != nil {
		return fail(err)
	}
	ln6, err := inheritedListener(hostguard.ProxyListen6FD, "listen6")
	if err != nil {
		ln6 = nil // no IPv6 on this host
	}
	ready := os.NewFile(hostguard.ProxyReadyFD, "ready")

	ctx, stop := notifyContext()
	defer stop()
	var threats policy.ThreatChecker
	st, err := managedThreats(cfg.Policy)
	if err != nil {
		fmt.Fprintf(os.Stderr, "denyout proxy: threatlists: %v (continuing)\n", err)
	} else {
		threats = st
	}
	startDebugStats()
	srv, sink, err := startManagedProxy(ctx, cfg, ln4, ln6, threats, settings.EnvBool(os.Getenv("DENYOUT_TLS_INSECURE_UPSTREAM")))
	if err != nil {
		return fail(err)
	}
	defer sink.Close()
	if _, err := io.WriteString(ready, "ready\n"); err != nil {
		return fail(err)
	}
	_ = ready.Close()
	if st != nil {
		go refreshThreats(ctx, st)
	}
	<-ctx.Done()
	_ = srv.Close()
	return 0
}
