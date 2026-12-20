// windowsRemote (wrserver) is a small TCP server that exposes a persistent
// Windows shell (cmd.exe or PowerShell) over a newline-delimited JSON
// protocol, so an AI agent can drive a remote PC through an ngrok-style
// tunnel.
//
// Protocol (one JSON object per line, UTF-8):
//
//	client -> server: {"type":"auth","token":"..."}
//	server -> client: {"type":"auth_ok","shell":"pwsh","pid":123,"cwd":"C:\\..."}
//	              or: {"type":"auth_failed","error":"..."}
//
//	client -> server: {"type":"exec","cmd":"dir","timeout":60}
//	server -> client: {"type":"chunk","stream":"stdout","data":"..."}   (0..n)
//	              or: {"type":"result","exit_code":0,"duration_ms":12,"truncated":false}
//
//	client -> server: {"type":"ping"}            -> {"type":"pong"}
//	client -> server: {"type":"info"}            -> {"type":"info","shell":"pwsh","pid":123,"cwd":"...","uptime_sec":42}
//	client -> server: {"type":"kill"}            -> {"type":"killed"}   (shell is restarted)
//
// The shell process is owned by the server, not by a connection: working
// directory, environment and state survive disconnects and tunnel drops.
//
// Concurrency model: each shell session owns exactly two pump goroutines
// (one per pipe) that feed a single `lines` channel. drain() and exec() are
// the only consumers, serialized by the session mutex, so a bufio.Reader is
// never read by two goroutines at once.
package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// ansiRe matches ANSI escape sequences (colors, cursor moves) so they can be
// stripped from shell output before it reaches the client.
var ansiRe = regexp.MustCompile("\x1b\\[[0-9;]*[a-zA-Z]")

func stripANSI(s string) string {
	return ansiRe.ReplaceAllString(s, "")
}

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

type Config struct {
	Listen         string   `json:"listen"`
	HTTPListen     string   `json:"http_listen"`
	Token          string   `json:"token"`
	AllowIPs       []string `json:"allow_ips"`
	Shell          string   `json:"shell"`
	ShellArgs      []string `json:"shell_args"`
	MaxOutputBytes int      `json:"max_output_bytes"`
	LogFile        string   `json:"log_file"`
}

func defaultConfig() Config {
	return Config{
		Listen:         "127.0.0.1:9736",
		HTTPListen:     "127.0.0.1:9737",
		Token:          "",
		AllowIPs:       []string{},
		Shell:          "pwsh",
		ShellArgs:      []string{"-NoLogo", "-NoProfile", "-NonInteractive"},
		MaxOutputBytes: 10 * 1024 * 1024,
		LogFile:        "wrserver.log",
	}
}

func loadConfig(path string) (Config, error) {
	cfg := defaultConfig()
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return cfg, nil
		}
		return cfg, err
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return cfg, fmt.Errorf("parse %s: %w", path, err)
	}
	if cfg.Listen == "" {
		cfg.Listen = defaultConfig().Listen
	}
	if cfg.Shell == "" {
		cfg.Shell = defaultConfig().Shell
	}
	if len(cfg.ShellArgs) == 0 {
		cfg.ShellArgs = defaultConfig().ShellArgs
	}
	if cfg.MaxOutputBytes <= 0 {
		cfg.MaxOutputBytes = defaultConfig().MaxOutputBytes
	}
	return cfg, nil
}

func saveConfig(path string, cfg Config) error {
	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	return os.WriteFile(path, raw, 0o600)
}

// generateToken returns 32 bytes of CSPRNG entropy, hex-encoded (256 bits).
func generateToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// ---------------------------------------------------------------------------
// Wire protocol
// ---------------------------------------------------------------------------

type request struct {
	Type    string `json:"type"`
	Token   string `json:"token"`
	Cmd     string `json:"cmd"`
	Timeout int    `json:"timeout"`
}

type authOK struct {
	Type  string `json:"type"`
	Shell string `json:"shell"`
	PID   int    `json:"pid"`
	CWD   string `json:"cwd"`
}

type authFailed struct {
	Type  string `json:"type"`
	Error string `json:"error"`
}

type chunkMsg struct {
	Type   string `json:"type"`
	Stream string `json:"stream"`
	Data   string `json:"data"`
}

type resultMsg struct {
	Type       string `json:"type"`
	ExitCode   int    `json:"exit_code"`
	DurationMS int64  `json:"duration_ms"`
	Truncated  bool   `json:"truncated"`
}

type pongMsg struct {
	Type string `json:"type"`
}

type infoMsg struct {
	Type      string `json:"type"`
	Shell     string `json:"shell"`
	PID       int    `json:"pid"`
	CWD       string `json:"cwd"`
	UptimeSec int64  `json:"uptime_sec"`
}

type errMsg struct {
	Type  string `json:"type"`
	Error string `json:"error"`
}

type killedMsg struct {
	Type string `json:"type"`
}

// ---------------------------------------------------------------------------
// Shell session
// ---------------------------------------------------------------------------

const (
	markerPrefix = "__WR__"
	markerSuffix = "__"
)

// outLine is one line read from the shell's stdout or stderr.
type outLine struct {
	stream string
	line   string
	err    error
}

type shellSession struct {
	mu       sync.Mutex
	metaMu   sync.RWMutex // guards cwd without blocking on exec
	cmd      *exec.Cmd
	stdin    io.WriteCloser
	stdout   *bufio.Reader
	stderr   *bufio.Reader
	lines    chan outLine // fed by the two pump goroutines
	shell    string
	isCmd    bool // true when the shell is cmd.exe (different wrapper)
	pid      int
	cwd      string
	started  time.Time
	seq      int
	killFlag chan struct{} // closed when the shell dies; unblocks waiting readers
}

func newShellSession(cfg Config) (*shellSession, error) {
	s := &shellSession{shell: cfg.Shell}
	s.isCmd = isCmdShell(cfg.Shell)
	if err := s.spawn(cfg); err != nil {
		return nil, err
	}
	return s, nil
}

// resolveShell returns a runnable shell and matching default args. If the
// requested shell is not found in PATH, it falls back across pwsh ->
// powershell -> cmd so servers without PowerShell 7 still start cleanly.
func resolveShell(shell string, args []string) (resolvedShell string, resolvedArgs []string, fellBack bool, err error) {
	if _, lookErr := exec.LookPath(shell); lookErr == nil {
		return shell, defaultArgsForShell(shell, args), false, nil
	}
	base := strings.ToLower(filepath.Base(shell))
	var candidates []string
	switch base {
	case "pwsh", "pwsh.exe":
		candidates = []string{"powershell", "cmd"}
	case "powershell", "powershell.exe":
		candidates = []string{"cmd"}
	default:
		return shell, args, false, fmt.Errorf("shell %q not found in PATH", shell)
	}
	for _, cand := range candidates {
		if _, lookErr := exec.LookPath(cand); lookErr == nil {
			return cand, defaultArgsForShell(cand, nil), true, nil
		}
	}
	return shell, args, false, fmt.Errorf("shell %q not found in PATH (tried fallback: %s)", shell, strings.Join(candidates, ", "))
}

func defaultArgsForShell(shell string, args []string) []string {
	if isCmdShell(shell) {
		if len(args) == 0 || looksLikePowerShellArgs(args) {
			return []string{"/Q"}
		}
		return args
	}
	if len(args) == 0 {
		return []string{"-NoLogo", "-NoProfile", "-NonInteractive"}
	}
	return args
}

func looksLikePowerShellArgs(args []string) bool {
	for _, a := range args {
		la := strings.ToLower(a)
		if la == "-nologo" || la == "-noprofile" || la == "-noninteractive" {
			return true
		}
	}
	return false
}

// isCmdShell reports whether the shell executable is cmd.exe, which needs a
// different command wrapper (%ERRORLEVEL% instead of $LASTEXITCODE).
func isCmdShell(shell string) bool {
	base := strings.ToLower(filepath.Base(shell))
	return base == "cmd" || base == "cmd.exe"
}

func (s *shellSession) spawn(cfg Config) error {
	cmd := exec.Command(s.shell, cfg.ShellArgs...)
	cmd.Dir = cwdOrHome()
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return fmt.Errorf("stdin pipe: %w", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return fmt.Errorf("stdout pipe: %w", err)
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return fmt.Errorf("stderr pipe: %w", err)
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start %s: %w", s.shell, err)
	}
	s.cmd = cmd
	s.stdin = stdin
	s.stdout = bufio.NewReader(stdout)
	s.stderr = bufio.NewReader(stderr)
	s.pid = cmd.Process.Pid
	s.started = time.Now()
	s.seq = 0
	s.cwd = cmd.Dir
	s.killFlag = make(chan struct{})
	s.lines = make(chan outLine, 256)

	// Reap the process in the background so it never becomes a zombie and so
	// blocked readers can be released when the shell dies.
	go func() {
		_ = cmd.Wait()
		close(s.killFlag)
	}()

	// The only two goroutines that ever read the pipes.
	go s.pump(s.stdout, "stdout")
	go s.pump(s.stderr, "stderr")

	// Warm-up: force UTF-8 output encoding and wait for an init marker so
	// banner/prompt/setup echoes never leak into the first exec, even on slow PCs.
	const initMarker = "__WR_READY__"
	if s.isCmd {
		_, _ = fmt.Fprint(s.stdin, "chcp 65001 > nul\necho "+initMarker+"\n")
	} else {
		_, _ = fmt.Fprint(s.stdin, "[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false); $OutputEncoding = [System.Text.UTF8Encoding]::new($false)\n\""+initMarker+"\"\n")
	}
	s.waitReady(initMarker, 10*time.Second)
	return nil
}

// waitReady drains output until the shell outputs the exact initMarker line
// (ignoring its echoed input line), or until timeout / shell death.
func (s *shellSession) waitReady(initMarker string, timeout time.Duration) {
	deadline := time.After(timeout)
	for {
		select {
		case <-deadline:
			return
		case ol := <-s.lines:
			if ol.line == "" && ol.err != nil {
				return
			}
			t := strings.TrimSpace(ol.line)
			if t == initMarker || (s.isCmd && !strings.Contains(t, "echo "+initMarker) && strings.HasSuffix(t, initMarker)) {
				return
			}
		case <-s.killFlag:
			return
		}
	}
}

// pump reads lines from one pipe and feeds the session channel until EOF.
func (s *shellSession) pump(r *bufio.Reader, stream string) {
	for {
		line, err := r.ReadString('\n')
		s.lines <- outLine{stream, line, err}
		if err != nil {
			return
		}
	}
}

func cwdOrHome() string {
	if d, err := os.Getwd(); err == nil {
		return d
	}
	if h, err := os.UserHomeDir(); err == nil {
		return h
	}
	return `C:\`
}

// drain consumes and discards whatever the shell emits within the deadline.
func (s *shellSession) drain(d time.Duration) {
	deadline := time.After(d)
	for {
		select {
		case <-deadline:
			return
		case ol := <-s.lines:
			if ol.line == "" && ol.err != nil {
				return // EOF: shell died
			}
		case <-s.killFlag:
			return
		}
	}
}

// terminate kills the shell process.
func (s *shellSession) terminate() {
	if s.cmd != nil && s.cmd.Process != nil {
		_ = s.cmd.Process.Kill()
	}
}

func (s *shellSession) isDead() bool {
	select {
	case <-s.killFlag:
		return true
	default:
		return false
	}
}

func (s *shellSession) setCwd(dir string) {
	if dir == "" {
		return
	}
	s.metaMu.Lock()
	s.cwd = dir
	s.metaMu.Unlock()
}

func (s *shellSession) getCwd() string {
	s.metaMu.RLock()
	defer s.metaMu.RUnlock()
	return s.cwd
}

func shPID(s *shellSession) int {
	if s == nil {
		return 0
	}
	return s.pid
}

func shCwd(s *shellSession) string {
	if s == nil {
		return ""
	}
	return s.getCwd()
}

func shUptime(s *shellSession) int64 {
	if s == nil {
		return 0
	}
	return int64(time.Since(s.started).Seconds())
}

// ---------------------------------------------------------------------------
// Server
// ---------------------------------------------------------------------------

type Server struct {
	cfg     Config
	shell   *shellSession
	shellMu sync.Mutex // guards the shell pointer (start/restart/shutdown)
	lnMu    sync.Mutex
	ln      net.Listener
	httpSrv *http.Server
	logf    *log.Logger

	authAttempts sync.Map // ip -> *attemptState
}

type attemptState struct {
	mu       sync.Mutex
	count    int
	lastFail time.Time
	locked   bool
}

func NewServer(cfg Config, logf *log.Logger) *Server {
	return &Server{cfg: cfg, logf: logf}
}

func (sv *Server) StartShell() error {
	sv.shellMu.Lock()
	defer sv.shellMu.Unlock()
	s, err := newShellSession(sv.cfg)
	if err != nil {
		return err
	}
	sv.shell = s
	sv.logf.Printf("shell started: %s (pid %d)", s.shell, s.pid)
	return nil
}

func (sv *Server) restartShell() (*shellSession, error) {
	sv.shellMu.Lock()
	defer sv.shellMu.Unlock()
	if sv.shell != nil {
		sv.shell.terminate()
		sv.shell = nil
	}
	s, err := newShellSession(sv.cfg)
	if err != nil {
		return nil, err
	}
	sv.shell = s
	sv.logf.Printf("shell restarted: %s (pid %d)", s.shell, s.pid)
	return s, nil
}

func (sv *Server) ensureShell() (*shellSession, error) {
	sv.shellMu.Lock()
	s := sv.shell
	if s != nil && !s.isDead() {
		sv.shellMu.Unlock()
		return s, nil
	}
	if s != nil {
		sv.logf.Printf("shell (pid %d) died, auto-restarting", s.pid)
		s.terminate()
		sv.shell = nil
	}
	newS, err := newShellSession(sv.cfg)
	if err != nil {
		sv.shellMu.Unlock()
		return nil, err
	}
	sv.shell = newS
	sv.logf.Printf("shell auto-restarted: %s (pid %d)", newS.shell, newS.pid)
	sv.shellMu.Unlock()
	return newS, nil
}

func (sv *Server) Shutdown() {
	sv.lnMu.Lock()
	ln := sv.ln
	hs := sv.httpSrv
	sv.lnMu.Unlock()
	if ln != nil {
		_ = ln.Close()
	}
	if hs != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		_ = hs.Shutdown(ctx)
		cancel()
	}
	sv.shellMu.Lock()
	if sv.shell != nil {
		sv.shell.terminate()
		sv.shell = nil
	}
	sv.shellMu.Unlock()
}

func (sv *Server) currentShell() *shellSession {
	sv.shellMu.Lock()
	defer sv.shellMu.Unlock()
	return sv.shell
}

func (sv *Server) ListenAndServe() error {
	lc := net.ListenConfig{}
	ln, err := lc.Listen(context.Background(), "tcp", sv.cfg.Listen)
	if err != nil {
		return fmt.Errorf("listen %s: %w", sv.cfg.Listen, err)
	}
	sv.lnMu.Lock()
	sv.ln = ln
	sv.lnMu.Unlock()
	sv.logf.Printf("listening on %s (tcp)", sv.cfg.Listen)
	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			sv.logf.Printf("accept: %v", err)
			continue
		}
		go sv.handle(conn)
	}
}

// ListenAndServeHTTP starts the optional HTTP API server on cfg.HTTPListen.
func (sv *Server) ListenAndServeHTTP() error {
	hs := &http.Server{
		Addr:              sv.cfg.HTTPListen,
		Handler:           sv.HTTPHandler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	sv.lnMu.Lock()
	sv.httpSrv = hs
	sv.lnMu.Unlock()
	sv.logf.Printf("listening on http://%s (http)", sv.cfg.HTTPListen)
	err := hs.ListenAndServe()
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return fmt.Errorf("http listen %s: %w", sv.cfg.HTTPListen, err)
}

type httpExecResponse struct {
	Type       string `json:"type"`
	ExitCode   int    `json:"exit_code"`
	DurationMS int64  `json:"duration_ms"`
	Truncated  bool   `json:"truncated"`
	Stdout     string `json:"stdout"`
	Stderr     string `json:"stderr"`
	CWD        string `json:"cwd"`
}

func writeHTTPJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func extractHTTPToken(r *http.Request) string {
	if auth := r.Header.Get("Authorization"); auth != "" {
		if len(auth) > 7 && strings.EqualFold(auth[:7], "Bearer ") {
			return strings.TrimSpace(auth[7:])
		}
	}
	return strings.TrimSpace(r.Header.Get("X-WR-Token"))
}

// HTTPHandler returns the default-deny HTTP handler sharing the persistent
// shell session with the TCP server. Only /health is public (no sensitive data).
func (sv *Server) HTTPHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health" {
			if r.Method != http.MethodGet {
				writeHTTPJSON(w, http.StatusMethodNotAllowed, errMsg{Type: "error", Error: "method not allowed"})
				return
			}
			writeHTTPJSON(w, http.StatusOK, map[string]bool{"ok": true})
			return
		}

		remote, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil {
			remote = r.RemoteAddr
		}

		if len(sv.cfg.AllowIPs) > 0 && !ipAllowed(sv.cfg.AllowIPs, remote) {
			sv.logf.Printf("[%s] http rejected: ip not in allowlist", remote)
			writeHTTPJSON(w, http.StatusForbidden, authFailed{Type: "auth_failed", Error: "ip not allowed"})
			return
		}

		if sv.rateLimited(remote) {
			sv.logf.Printf("[%s] http rejected: auth rate limit", remote)
			writeHTTPJSON(w, http.StatusTooManyRequests, authFailed{Type: "auth_failed", Error: "too many auth attempts, try again later"})
			return
		}

		tok := extractHTTPToken(r)
		if tok == "" || !constantTimeEqual(tok, sv.cfg.Token) {
			sv.noteAuthFailure(remote)
			sv.logf.Printf("[%s] http rejected: bad token", remote)
			writeHTTPJSON(w, http.StatusUnauthorized, authFailed{Type: "auth_failed", Error: "invalid token"})
			return
		}
		sv.noteAuthSuccess(remote)

		switch r.URL.Path {
		case "/ping":
			if r.Method != http.MethodGet {
				writeHTTPJSON(w, http.StatusMethodNotAllowed, errMsg{Type: "error", Error: "method not allowed"})
				return
			}
			writeHTTPJSON(w, http.StatusOK, pongMsg{Type: "pong"})

		case "/info":
			if r.Method != http.MethodGet {
				writeHTTPJSON(w, http.StatusMethodNotAllowed, errMsg{Type: "error", Error: "method not allowed"})
				return
			}
			sh := sv.currentShell()
			writeHTTPJSON(w, http.StatusOK, infoMsg{
				Type:      "info",
				Shell:     sv.cfg.Shell,
				PID:       shPID(sh),
				CWD:       shCwd(sh),
				UptimeSec: shUptime(sh),
			})

		case "/exec":
			if r.Method != http.MethodPost {
				writeHTTPJSON(w, http.StatusMethodNotAllowed, errMsg{Type: "error", Error: "method not allowed"})
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, maxRequestBytes)
			var req request
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				writeHTTPJSON(w, http.StatusBadRequest, errMsg{Type: "error", Error: "invalid json body"})
				return
			}
			var stdoutBuf, stderrBuf strings.Builder
			res, execErr := sv.runExec(remote, req, func(stream, data string) {
				if stream == "stderr" {
					stderrBuf.WriteString(data)
				} else {
					stdoutBuf.WriteString(data)
				}
			})
			if execErr != nil {
				writeHTTPJSON(w, http.StatusInternalServerError, errMsg{Type: "error", Error: execErr.Error()})
				return
			}
			sh := sv.currentShell()
			writeHTTPJSON(w, http.StatusOK, httpExecResponse{
				Type:       "result",
				ExitCode:   res.ExitCode,
				DurationMS: res.DurationMS,
				Truncated:  res.Truncated,
				Stdout:     stdoutBuf.String(),
				Stderr:     stderrBuf.String(),
				CWD:        shCwd(sh),
			})

		case "/kill":
			if r.Method != http.MethodPost {
				writeHTTPJSON(w, http.StatusMethodNotAllowed, errMsg{Type: "error", Error: "method not allowed"})
				return
			}
			sv.logf.Printf("[%s] http kill requested", remote)
			sh, err := sv.restartShell()
			if err != nil {
				sv.logf.Printf("[%s] shell restart failed: %v", remote, err)
				writeHTTPJSON(w, http.StatusInternalServerError, errMsg{Type: "error", Error: "shell restart failed: " + err.Error()})
				return
			}
			writeHTTPJSON(w, http.StatusOK, struct {
				Type  string `json:"type"`
				Shell string `json:"shell"`
				PID   int    `json:"pid"`
				CWD   string `json:"cwd"`
			}{
				Type:  "killed",
				Shell: sv.cfg.Shell,
				PID:   shPID(sh),
				CWD:   shCwd(sh),
			})

		default:
			writeHTTPJSON(w, http.StatusNotFound, errMsg{Type: "error", Error: "not found"})
		}
	})
}

func (sv *Server) handle(conn net.Conn) {
	defer conn.Close()
	remote, _, _ := net.SplitHostPort(conn.RemoteAddr().String())

	// Optional IP allowlist (checked before anything else).
	if len(sv.cfg.AllowIPs) > 0 && !ipAllowed(sv.cfg.AllowIPs, remote) {
		sv.logf.Printf("[%s] rejected: ip not in allowlist", remote)
		writeJSON(conn, errMsg{Type: "auth_failed", Error: "ip not allowed"})
		return
	}

	// Rate-limit auth attempts per IP: 10 failures -> 60s lockout.
	if sv.rateLimited(remote) {
		sv.logf.Printf("[%s] rejected: auth rate limit", remote)
		writeJSON(conn, errMsg{Type: "auth_failed", Error: "too many auth attempts, try again later"})
		return
	}

	r := bufio.NewReader(conn)
	w := bufio.NewWriter(conn)

	// --- Handshake: first line must be auth ---
	_ = conn.SetReadDeadline(time.Now().Add(authTimeout))
	line, err := readLineLimited(r, maxRequestBytes)
	if err != nil {
		if errors.Is(err, errLineTooLong) {
			sv.logf.Printf("[%s] rejected: auth frame too large", remote)
			writeJSONConn(w, errMsg{Type: "auth_failed", Error: "frame too large"})
			w.Flush()
		}
		return
	}
	_ = conn.SetReadDeadline(time.Time{})

	var req request
	if err := json.Unmarshal([]byte(strings.TrimSpace(line)), &req); err != nil || req.Type != "auth" {
		writeJSONConn(w, errMsg{Type: "auth_failed", Error: "expected auth frame"})
		w.Flush()
		return
	}
	if !constantTimeEqual(req.Token, sv.cfg.Token) {
		sv.noteAuthFailure(remote)
		sv.logf.Printf("[%s] rejected: bad token", remote)
		writeJSONConn(w, authFailed{Type: "auth_failed", Error: "invalid token"})
		w.Flush()
		return
	}
	sv.noteAuthSuccess(remote)
	sv.logf.Printf("[%s] auth ok", remote)
	defer sv.logf.Printf("[%s] disconnected", remote)

	sh := sv.currentShell()
	writeJSONConn(w, authOK{Type: "auth_ok", Shell: sv.cfg.Shell, PID: shPID(sh), CWD: shCwd(sh)})
	w.Flush()

	// --- Command loop ---
	for {
		line, err := readLineLimited(r, maxRequestBytes)
		if err != nil {
			if errors.Is(err, errLineTooLong) {
				writeJSONConn(w, errMsg{Type: "error", Error: "request too large"})
				w.Flush()
			}
			return
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var req request
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			writeJSONConn(w, errMsg{Type: "error", Error: "malformed json"})
			w.Flush()
			continue
		}

		switch req.Type {
		case "ping":
			writeJSONConn(w, pongMsg{Type: "pong"})
		case "info":
			sh := sv.currentShell()
			writeJSONConn(w, infoMsg{
				Type:      "info",
				Shell:     sv.cfg.Shell,
				PID:       shPID(sh),
				CWD:       shCwd(sh),
				UptimeSec: shUptime(sh),
			})
		case "exec":
			sv.exec(w, remote, req)
		case "kill":
			sv.logf.Printf("[%s] kill requested", remote)
			if _, err := sv.restartShell(); err != nil {
				sv.logf.Printf("[%s] shell restart failed: %v", remote, err)
				writeJSONConn(w, errMsg{Type: "error", Error: "shell restart failed: " + err.Error()})
			} else {
				writeJSONConn(w, killedMsg{Type: "killed"})
			}
		default:
			writeJSONConn(w, errMsg{Type: "error", Error: "unknown type: " + req.Type})
		}
		w.Flush()
	}
}

// exec runs one command on the persistent shell over TCP, streaming chunks.
func (sv *Server) exec(w *bufio.Writer, remote string, req request) {
	res, err := sv.runExec(remote, req, func(stream, data string) {
		writeJSONConn(w, chunkMsg{Type: "chunk", Stream: stream, Data: data})
		w.Flush()
	})
	if err != nil {
		writeJSONConn(w, errMsg{Type: "error", Error: err.Error()})
		return
	}
	writeJSONConn(w, res)
	w.Flush()
}

// runExec executes one command on the persistent shell and invokes onChunk for
// every sanitized output line (stdout/stderr) until completion, timeout, or
// shell death. Shared by both the TCP and HTTP transports.
func (sv *Server) runExec(remote string, req request, onChunk func(stream, data string)) (resultMsg, error) {
	sh, err := sv.ensureShell()
	if err != nil {
		return resultMsg{}, fmt.Errorf("no shell session: %w", err)
	}

	timeout := time.Duration(req.Timeout) * time.Second
	if timeout <= 0 {
		timeout = 120 * time.Second
	}
	if timeout > 3600*time.Second {
		timeout = 3600 * time.Second
	}

	sh.mu.Lock()
	defer sh.mu.Unlock()

	// Drop any stale lines left over from a previous timed-out command.
flush:
	for {
		select {
		case <-sh.lines:
		default:
			break flush
		}
	}

	start := time.Now()
	sh.seq++
	id := fmt.Sprintf("%d_%d", sh.seq, time.Now().UnixNano())
	marker := markerPrefix + id + markerSuffix

	// cmd.exe and PowerShell need different completion wrappers. Both append
	// the current working directory after the exit code so sh.cwd stays in sync.
	var wrapped string
	if sh.isCmd {
		wrapped = req.Cmd + "\n" +
			"echo " + marker + ":%ERRORLEVEL%:%CD%\n"
	} else {
		wrapped = "$global:LASTEXITCODE = 0\n" +
			req.Cmd + "\n" +
			"$__wr_ok = $?\n" +
			"$__wr = $LASTEXITCODE\n" +
			"if ($null -eq $__wr) { $__wr = 0 }\n" +
			"if ($__wr -eq 0 -and -not $__wr_ok) { $__wr = 1 }\n" +
			"\"" + marker + "\" + \":\" + \"$__wr\" + \":\" + (Get-Location).Path\n"
	}

	// Lines the shell echoes back (prompt + each input line) are discarded so
	// the client only sees real output. Checked BEFORE the marker, because the
	// echoed marker line itself contains the marker text.
	echoSet := map[string]bool{}
	for _, l := range strings.Split(wrapped, "\n") {
		if t := strings.TrimSpace(strings.TrimRight(l, "\r")); t != "" {
			echoSet[t] = true
		}
	}

	if _, err := fmt.Fprint(sh.stdin, wrapped); err != nil {
		return resultMsg{}, fmt.Errorf("write to shell: %w", err)
	}

	deadline := time.Now().Add(timeout)
	truncated := false
	totalBytes := 0
	exitCode := -1
	timedOut := false
	seenOutput := false

loop:
	for {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			timedOut = true
			break
		}
		select {
		case ol := <-sh.lines:
			if ol.line == "" {
				if ol.err != nil && errors.Is(ol.err, io.EOF) {
					break loop
				}
				continue
			}
			trimmed := strings.TrimRight(ol.line, "\r\n")
			if isPromptEcho(trimmed, echoSet) {
				continue
			}
			if !seenOutput && strings.TrimSpace(trimmed) == "" {
				continue // skip leading blank lines emitted during prompt echo
			}
			if code, cwd, ok := parseMarkerLine(ol.line, marker); ok {
				exitCode = code
				if cwd != "" {
					sh.setCwd(cwd)
				}
				break loop
			}
			seenOutput = true
			clean := stripANSI(ol.line)
			if sv.cfg.MaxOutputBytes > 0 {
				if len(clean) > sv.cfg.MaxOutputBytes || totalBytes+len(clean) > sv.cfg.MaxOutputBytes {
					truncated = true
					continue
				}
				totalBytes += len(clean)
			}
			if onChunk != nil {
				onChunk(ol.stream, clean)
			}
		case <-time.After(min(remaining, 200*time.Millisecond)):
			// Re-check the deadline.
		case <-sh.killFlag:
			break loop
		}
	}

	// On timeout the command keeps running inside the shell; drain until the
	// marker shows up (bounded) so the next exec does not inherit stale lines.
	if timedOut {
		drainDeadline := time.Now().Add(5 * time.Minute)
	drainLoop:
		for {
			if time.Now().After(drainDeadline) {
				break
			}
			select {
			case ol := <-sh.lines:
				if ol.line == "" && ol.err != nil {
					break drainLoop
				}
				if _, cwd, ok := parseMarkerLine(ol.line, marker); ok {
					if cwd != "" {
						sh.setCwd(cwd)
					}
					break drainLoop
				}
			case <-time.After(5 * time.Second):
				break drainLoop
			case <-sh.killFlag:
				break drainLoop
			}
		}
	}

	durMS := time.Since(start).Milliseconds()
	result := resultMsg{
		Type:       "result",
		ExitCode:   exitCode,
		DurationMS: durMS,
		Truncated:  truncated,
	}
	if timedOut {
		result.ExitCode = -1
	}
	sv.logf.Printf("[%s] exec exit=%d dur=%dms truncated=%t timeout=%t", remote, result.ExitCode, durMS, truncated, timedOut)
	return result, nil
}

// isPromptEcho reports whether trimmed is a shell-echoed input line, either
// verbatim or prefixed by a PowerShell/cmd prompt ("PS C:\path>", "C:\path>",
// or continuation ">>").
func isPromptEcho(trimmed string, echoSet map[string]bool) bool {
	if t := strings.TrimSpace(trimmed); t != "" && echoSet[t] {
		return true
	}
	idx := strings.Index(trimmed, ">")
	if idx < 0 {
		return false
	}
	prefix := strings.TrimSpace(trimmed[:idx])
	if !looksLikePrompt(prefix) {
		return false
	}
	after := strings.TrimSpace(strings.TrimLeft(trimmed[idx+1:], ">"))
	if after == "" {
		return true
	}
	return echoSet[after]
}

func looksLikePrompt(prefix string) bool {
	if prefix == "" {
		return true
	}
	if strings.HasPrefix(prefix, "PS ") || prefix == "PS" || strings.HasPrefix(prefix, ">") {
		return true
	}
	// Windows drive path (e.g. C:\...) or POSIX-like prompt path.
	if len(prefix) >= 2 && prefix[1] == ':' && ((prefix[0] >= 'A' && prefix[0] <= 'Z') || (prefix[0] >= 'a' && prefix[0] <= 'z')) {
		return true
	}
	return strings.Contains(prefix, `\`) || strings.HasPrefix(prefix, "/")
}

// parseMarkerLine extracts exit code and optional cwd from "<marker>:<code>:<cwd>".
// Using the position of marker+":" avoids being confused by colons earlier in
// the line, and strings.Cut preserves colons inside Windows paths (e.g. C:\).
func parseMarkerLine(line, marker string) (code int, cwd string, ok bool) {
	token := marker + ":"
	pos := strings.Index(line, token)
	if pos < 0 {
		return 0, "", false
	}
	rest := strings.TrimRight(line[pos+len(token):], "\r\n")
	codeStr, cwdStr, hasCwd := strings.Cut(rest, ":")
	c, err := strconv.Atoi(strings.TrimSpace(codeStr))
	if err != nil {
		return -1, "", true
	}
	if hasCwd {
		cwd = strings.TrimSpace(cwdStr)
	}
	return c, cwd, true
}

// ---------------------------------------------------------------------------
// Auth helpers
// ---------------------------------------------------------------------------

func constantTimeEqual(a, b string) bool {
	ha := sha256.Sum256([]byte(a))
	hb := sha256.Sum256([]byte(b))
	return subtle.ConstantTimeCompare(ha[:], hb[:]) == 1
}

func ipAllowed(list []string, ip string) bool {
	for _, entry := range list {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		if _, cidr, err := net.ParseCIDR(entry); err == nil {
			if parsed := net.ParseIP(ip); parsed != nil && cidr.Contains(parsed) {
				return true
			}
			continue
		}
		if entry == ip {
			return true
		}
	}
	return false
}

const (
	authMaxFails    = 10
	authLockout     = 60 * time.Second
	authTimeout     = 10 * time.Second
	maxRequestBytes = 1024 * 1024 // 1 MiB max per incoming JSON line
)

var errLineTooLong = errors.New("line exceeds maximum allowed length")

func (sv *Server) rateLimited(ip string) bool {
	v, ok := sv.authAttempts.Load(ip)
	if !ok {
		return false
	}
	st := v.(*attemptState)
	st.mu.Lock()
	expired := time.Since(st.lastFail) >= authLockout
	locked := st.locked
	if expired {
		st.locked = false
		st.count = 0
		locked = false
	}
	st.mu.Unlock()
	if expired {
		sv.authAttempts.Delete(ip)
	}
	return locked
}

func (sv *Server) noteAuthFailure(ip string) {
	now := time.Now()
	sv.pruneAuthAttempts(now)
	v, _ := sv.authAttempts.LoadOrStore(ip, &attemptState{})
	st := v.(*attemptState)
	st.mu.Lock()
	defer st.mu.Unlock()
	if now.Sub(st.lastFail) >= authLockout {
		st.count = 0
		st.locked = false
	}
	st.count++
	st.lastFail = now
	if st.count >= authMaxFails {
		st.locked = true
	}
}

func (sv *Server) noteAuthSuccess(ip string) {
	sv.authAttempts.Delete(ip)
}

func (sv *Server) pruneAuthAttempts(now time.Time) {
	sv.authAttempts.Range(func(k, v any) bool {
		st := v.(*attemptState)
		st.mu.Lock()
		expired := !st.lastFail.IsZero() && now.Sub(st.lastFail) >= authLockout
		st.mu.Unlock()
		if expired {
			sv.authAttempts.Delete(k)
		}
		return true
	})
}

// ---------------------------------------------------------------------------
// I/O helpers
// ---------------------------------------------------------------------------

func readLineLimited(r *bufio.Reader, limit int) (string, error) {
	var buf []byte
	for {
		frag, err := r.ReadSlice('\n')
		if len(buf)+len(frag) > limit {
			return "", errLineTooLong
		}
		buf = append(buf, frag...)
		if err == nil {
			return string(buf), nil
		}
		if !errors.Is(err, bufio.ErrBufferFull) {
			return string(buf), err
		}
	}
}

func maskToken(tok string) string {
	if len(tok) <= 12 {
		return "***"
	}
	return tok[:8] + "..." + tok[len(tok)-5:]
}

func writeJSON(w io.Writer, v any) {
	b, _ := json.Marshal(v)
	w.Write(b)
	w.Write([]byte("\n"))
}

func writeJSONConn(w *bufio.Writer, v any) {
	b, _ := json.Marshal(v)
	w.Write(b)
	w.WriteByte('\n')
}

// ---------------------------------------------------------------------------
// main
// ---------------------------------------------------------------------------

func main() {
	dirFlag := flag.String("dir", "", "directory containing config.json (default: executable's directory)")
	listenFlag := flag.String("listen", "", "override TCP listen address (host:port)")
	httpListenFlag := flag.String("http-listen", "", "override HTTP listen address (host:port, or 'off' to disable)")
	shellFlag := flag.String("shell", "", "override shell executable (pwsh, powershell, or cmd)")
	showTokenFlag := flag.Bool("show-token", false, "print the full token on startup (always printed on first run)")
	flag.Parse()

	baseDir := *dirFlag
	if baseDir == "" {
		if exe, err := os.Executable(); err == nil {
			baseDir = filepath.Dir(exe)
		} else {
			baseDir, _ = os.Getwd()
		}
	}
	cfgPath := filepath.Join(baseDir, "config.json")

	cfg, err := loadConfig(cfgPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "config: %v\n", err)
		os.Exit(1)
	}
	if *listenFlag != "" {
		cfg.Listen = *listenFlag
	}
	if *httpListenFlag != "" {
		if strings.EqualFold(*httpListenFlag, "off") {
			cfg.HTTPListen = ""
		} else {
			cfg.HTTPListen = *httpListenFlag
		}
	}
	if *shellFlag != "" {
		cfg.Shell = *shellFlag
		cfg.ShellArgs = defaultArgsForShell(cfg.Shell, nil)
	}

	// First run: generate the 256-bit token and persist it.
	tokenGenerated := false
	if cfg.Token == "" {
		tok, err := generateToken()
		if err != nil {
			fmt.Fprintf(os.Stderr, "token: %v\n", err)
			os.Exit(1)
		}
		cfg.Token = tok
		tokenGenerated = true
		if err := saveConfig(cfgPath, cfg); err != nil {
			fmt.Fprintf(os.Stderr, "save config: %v\n", err)
			os.Exit(1)
		}
	}

	// Logging: file + console.
	var logWriters []io.Writer
	logFile := cfg.LogFile
	if !filepath.IsAbs(logFile) {
		logFile = filepath.Join(baseDir, logFile)
	}
	if lf, err := os.OpenFile(logFile, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644); err == nil {
		defer lf.Close()
		logWriters = append(logWriters, lf, os.Stdout)
	} else {
		logWriters = append(logWriters, os.Stdout)
	}
	logf := log.New(io.MultiWriter(logWriters...), "", log.LstdFlags)

	// Resolve shell with fallback: pwsh -> powershell -> cmd.
	if resolved, resolvedArgs, fellBack, err := resolveShell(cfg.Shell, cfg.ShellArgs); err != nil {
		logf.Printf("shell resolve failed: %v", err)
	} else {
		if fellBack {
			logf.Printf("shell %q not found in PATH, falling back to %q", cfg.Shell, resolved)
		}
		cfg.Shell = resolved
		cfg.ShellArgs = resolvedArgs
	}

	sv := NewServer(cfg, logf)
	if err := sv.StartShell(); err != nil {
		logf.Printf("shell start failed: %v", err)
	}

	displayToken := maskToken(cfg.Token)
	if tokenGenerated || *showTokenFlag {
		displayToken = cfg.Token
	}

	fmt.Println("============================================================")
	fmt.Println(" windowsRemote (wrserver)")
	fmt.Println("============================================================")
	fmt.Printf(" tcp      : %s\n", cfg.Listen)
	if cfg.HTTPListen != "" {
		fmt.Printf(" http     : http://%s\n", cfg.HTTPListen)
	} else {
		fmt.Printf(" http     : disabled\n")
	}
	fmt.Printf(" shell    : %s %s\n", cfg.Shell, strings.Join(cfg.ShellArgs, " "))
	fmt.Printf(" config   : %s\n", cfgPath)
	fmt.Printf(" log      : %s\n", logFile)
	fmt.Printf(" token    : %s\n", displayToken)
	if len(cfg.AllowIPs) > 0 {
		fmt.Printf(" allow_ips: %s\n", strings.Join(cfg.AllowIPs, ", "))
	}
	fmt.Println("------------------------------------------------------------")
	fmt.Println(" Tunnel example (ngrok):  ngrok tcp " + portOf(cfg.Listen))
	if cfg.HTTPListen != "" {
		fmt.Println(" Tunnel example (HTTP) :  ngrok http " + portOf(cfg.HTTPListen))
	}
	fmt.Println("============================================================")

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		logf.Printf("shutting down...")
		sv.Shutdown()
	}()

	if cfg.HTTPListen != "" {
		go func() {
			if err := sv.ListenAndServeHTTP(); err != nil {
				logf.Printf("http server: %v", err)
			}
		}()
	}

	if err := sv.ListenAndServe(); err != nil {
		logf.Fatalf("server: %v", err)
	}
}

func portOf(addr string) string {
	if _, p, err := net.SplitHostPort(addr); err == nil {
		return p
	}
	return addr
}
