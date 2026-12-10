//go:build linux

package hostguard

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"runtime"
	"sync"
	"syscall"
	"time"
)

// proxyReadyTimeout bounds the wait for a new proxy process to start serving.
const proxyReadyTimeout = 20 * time.Second

// proxySupervisor runs the filtering proxy as its own user. The helper owns the
// listening sockets for as long as Protect is on and hands them to each proxy process,
// so nobody else can take the redirect port while a process is being replaced.
type proxySupervisor struct {
	mu        sync.Mutex
	ln4, ln6  *os.File
	port      int
	preferred int // port to try first (kept across helper restarts)
	account   proxyAccount
	config    []byte
	child     *proxyChild
	// command builds the proxy process; tests replace it.
	command func() *exec.Cmd
}

type proxyChild struct {
	proc *os.Process
	done chan struct{} // closed when the process has exited
}

var managedProxy = &proxySupervisor{command: managedProxyCommand}

func managedProxyCommand() *exec.Cmd {
	exe := helperBinary()
	if _, err := os.Stat(exe); err != nil {
		exe, _ = os.Executable()
	}
	return exec.Command(exe, "hostctl", "managed-proxy")
}

// Start makes sure a proxy serving cfg is running and returns the port. A running
// process with another configuration is replaced only after its successor is ready.
func (s *proxySupervisor) Start(acc proxyAccount, cfg ManagedProxyConfig) (int, error) {
	b, err := json.Marshal(cfg)
	if err != nil {
		return 0, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.child != nil && !s.child.exited() && bytes.Equal(b, s.config) && acc == s.account {
		return s.port, nil
	}
	opened := s.ln4 == nil
	if opened {
		if err := s.listenLocked(); err != nil {
			return 0, err
		}
	}
	next, err := s.launchLocked(acc, b)
	if err != nil {
		if opened {
			s.closeListenersLocked()
		}
		return 0, err
	}
	old := s.child
	s.child, s.config, s.account = next, b, acc
	if old != nil {
		go old.stop()
	}
	go s.watch(next)
	return s.port, nil
}

// Stop ends the proxy process and releases the port.
func (s *proxySupervisor) Stop() {
	s.mu.Lock()
	c := s.child
	s.child, s.config = nil, nil
	s.closeListenersLocked()
	s.mu.Unlock()
	if c != nil {
		c.stop()
	}
}

// Healthy reports whether a proxy process is running.
func (s *proxySupervisor) Healthy() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.child != nil && !s.child.exited()
}

func (s *proxySupervisor) listenLocked() error {
	ln, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", s.preferred))
	if err != nil {
		ln, err = net.Listen("tcp4", "127.0.0.1:0")
	}
	if err != nil {
		return err
	}
	defer ln.Close() // the duplicated descriptor keeps the socket listening
	port := ln.Addr().(*net.TCPAddr).Port
	f4, err := ln.(*net.TCPListener).File()
	if err != nil {
		return err
	}
	var f6 *os.File
	if ln6, err := net.Listen("tcp6", fmt.Sprintf("[::1]:%d", port)); err == nil {
		defer ln6.Close()
		if f6, err = ln6.(*net.TCPListener).File(); err != nil {
			f4.Close()
			return err
		}
	}
	s.ln4, s.ln6, s.port, s.preferred = f4, f6, port, port
	return nil
}

func (s *proxySupervisor) closeListenersLocked() {
	for _, f := range []*os.File{s.ln4, s.ln6} {
		if f != nil {
			_ = f.Close()
		}
	}
	s.ln4, s.ln6 = nil, nil
}

// proxyEnv is the whole environment of the proxy process: nothing the desktop user set.
func proxyEnv() []string {
	env := []string{
		"PATH=/usr/sbin:/usr/bin:/sbin:/bin",
		"HOME=" + proxyHomeDir(),
		"XDG_STATE_HOME=" + proxyHomeDir(),
		"XDG_CONFIG_HOME=" + proxyHomeDir(),
	}
	// Set on the service by an administrator (systemctl edit).
	for _, k := range []string{"DENYOUT_TLS_INSECURE_UPSTREAM", "DENYOUT_DEBUG_STATS", "SSL_CERT_FILE", "SSL_CERT_DIR", "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY"} {
		if v := os.Getenv(k); v != "" {
			env = append(env, k+"="+v)
		}
	}
	return env
}

func (s *proxySupervisor) launchLocked(acc proxyAccount, config []byte) (*proxyChild, error) {
	readyR, readyW, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	defer readyR.Close()
	defer readyW.Close()
	null, err := os.Open(os.DevNull)
	if err != nil {
		return nil, err
	}
	defer null.Close()
	ln6 := s.ln6
	if ln6 == nil {
		ln6 = null
	}
	cmd := s.command()
	cmd.Stdin = bytes.NewReader(config)
	cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
	cmd.ExtraFiles = []*os.File{s.ln4, ln6, readyW} // fds ProxyListenFD, ProxyListen6FD, ProxyReadyFD
	cmd.Env = append(proxyEnv(), cmd.Env...)
	if _, err := os.Stat(proxyHomeDir()); err == nil {
		cmd.Dir = proxyHomeDir()
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	if os.Geteuid() == 0 {
		cmd.SysProcAttr.Credential = &syscall.Credential{Uid: uint32(acc.UID), Gid: uint32(acc.GID), Groups: []uint32{}}
	}

	c := &proxyChild{done: make(chan struct{})}
	started := make(chan error, 1)
	go func() {
		// Pdeathsig follows the starting thread, so keep it for the child's lifetime.
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		if err := cmd.Start(); err != nil {
			started <- err
			close(c.done)
			return
		}
		c.proc = cmd.Process
		started <- nil
		if err := cmd.Wait(); err != nil {
			fmt.Fprintf(os.Stderr, "denyout helper: proxy exited: %v\n", err)
		}
		close(c.done)
	}()
	if err := <-started; err != nil {
		return nil, fmt.Errorf("start proxy: %w", err)
	}
	_ = readyW.Close() // so that a dead child ends the read below

	_ = readyR.SetReadDeadline(time.Now().Add(proxyReadyTimeout))
	line, err := bufio.NewReader(readyR).ReadString('\n')
	if err != nil || line != "ready\n" {
		c.stop()
		if err == nil {
			err = errors.New("unexpected reply")
		}
		return nil, fmt.Errorf("proxy did not become ready: %w (see journalctl -u %s)", err, helperUnitName)
	}
	return c, nil
}

// watch restarts the proxy if it exits on its own. While no process is running the
// watchdog applies the fail policy.
func (s *proxySupervisor) watch(c *proxyChild) {
	<-c.done
	for delay := 200 * time.Millisecond; ; delay = min(delay*3, 15*time.Second) {
		time.Sleep(delay)
		s.mu.Lock()
		if s.child != c { // stopped or replaced
			s.mu.Unlock()
			return
		}
		next, err := s.launchLocked(s.account, s.config)
		if err == nil {
			s.child = next
			s.mu.Unlock()
			go s.watch(next)
			return
		}
		s.mu.Unlock()
		fmt.Fprintf(os.Stderr, "denyout helper: restart proxy: %v\n", err)
	}
}

func (c *proxyChild) exited() bool {
	select {
	case <-c.done:
		return true
	default:
		return false
	}
}

// stop asks the process to finish and kills it if it does not.
func (c *proxyChild) stop() {
	if c.exited() {
		return
	}
	_ = c.proc.Signal(syscall.SIGTERM)
	select {
	case <-c.done:
	case <-time.After(5 * time.Second):
		_ = c.proc.Kill()
		<-c.done
	}
}
