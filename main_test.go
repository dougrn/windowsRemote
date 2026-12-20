package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestParseMarkerLine(t *testing.T) {
	marker := "__WR__1_12345__"

	code, cwd, ok := parseMarkerLine(marker+":0:C:\\Windows\\System32\r\n", marker)
	if !ok || code != 0 || cwd != `C:\Windows\System32` {
		t.Fatalf("expected (0, C:\\Windows\\System32, true), got (%d, %q, %t)", code, cwd, ok)
	}

	// Colon before the marker must not break exit code parsing.
	code, cwd, ok = parseMarkerLine("INFO: prefix "+marker+":42:D:\\proj:sub\n", marker)
	if !ok || code != 42 || cwd != `D:\proj:sub` {
		t.Fatalf("expected (42, D:\\proj:sub, true), got (%d, %q, %t)", code, cwd, ok)
	}

	// Legacy format without cwd.
	code, cwd, ok = parseMarkerLine(marker+":7\n", marker)
	if !ok || code != 7 || cwd != "" {
		t.Fatalf("expected (7, \"\", true), got (%d, %q, %t)", code, cwd, ok)
	}

	// Non-numeric code still matches marker and reports -1.
	code, _, ok = parseMarkerLine(marker+":notanumber:C:\\\n", marker)
	if !ok || code != -1 {
		t.Fatalf("expected (-1, _, true), got (%d, %t)", code, ok)
	}

	// Line without marker.
	if _, _, ok := parseMarkerLine("hello:0:world\n", marker); ok {
		t.Fatalf("expected ok=false when marker is absent")
	}
}

func TestIsPromptEcho(t *testing.T) {
	echoSet := map[string]bool{
		"Write-Output 'hi'": true,
		"echo __WR__1__:0":  true,
		"hi":                true,
	}

	cases := []struct {
		line string
		want bool
	}{
		{`PS C:\Users\test> Write-Output 'hi'`, true},
		{`C:\Windows>echo __WR__1__:0`, true},
		{`>> Write-Output 'hi'`, true},
		{`PS C:\Users\test> `, true},
		{`Write-Output 'hi'`, true},
		// Real output containing '>' must NOT be discarded as echo.
		{`tag> hi`, false},
		{`result > Write-Output 'hi'`, false},
		{`plain output line`, false},
	}

	for _, tc := range cases {
		if got := isPromptEcho(tc.line, echoSet); got != tc.want {
			t.Errorf("isPromptEcho(%q) = %t, want %t", tc.line, got, tc.want)
		}
	}
}

func TestReadLineLimited(t *testing.T) {
	// Within limit.
	r := bufio.NewReaderSize(strings.NewReader("hello\n"), 16)
	line, err := readLineLimited(r, 10)
	if err != nil || line != "hello\n" {
		t.Fatalf("expected hello\\n, got (%q, %v)", line, err)
	}

	// Spans multiple internal buffer fills, still within limit.
	big := strings.Repeat("a", 100) + "\n"
	r = bufio.NewReaderSize(strings.NewReader(big), 16)
	line, err = readLineLimited(r, 101)
	if err != nil || line != big {
		t.Fatalf("expected len=%d err=nil, got len=%d err=%v", len(big), len(line), err)
	}

	// Exceeds limit without newline.
	tooBig := strings.Repeat("b", 50)
	r = bufio.NewReaderSize(strings.NewReader(tooBig), 16)
	_, err = readLineLimited(r, 32)
	if !errors.Is(err, errLineTooLong) {
		t.Fatalf("expected errLineTooLong, got %v", err)
	}
}

func TestAuthRateLimitAndPrune(t *testing.T) {
	sv := NewServer(defaultConfig(), log.New(io.Discard, "", 0))
	ip := "198.51.100.10"

	for i := 0; i < authMaxFails-1; i++ {
		sv.noteAuthFailure(ip)
		if sv.rateLimited(ip) {
			t.Fatalf("rate limited too early at attempt %d", i+1)
		}
	}
	sv.noteAuthFailure(ip)
	if !sv.rateLimited(ip) {
		t.Fatalf("expected lockout after %d failures", authMaxFails)
	}

	// Backdate lastFail past lockout window -> prune removes it.
	v, ok := sv.authAttempts.Load(ip)
	if !ok {
		t.Fatalf("expected attempt state in map")
	}
	st := v.(*attemptState)
	st.mu.Lock()
	st.lastFail = time.Now().Add(-authLockout - time.Second)
	st.mu.Unlock()

	if sv.rateLimited(ip) {
		t.Fatalf("expected lockout to expire")
	}
	if _, exists := sv.authAttempts.Load(ip); exists {
		t.Fatalf("expected expired entry to be deleted from authAttempts")
	}

	sv.noteAuthFailure(ip)
	sv.noteAuthSuccess(ip)
	if _, exists := sv.authAttempts.Load(ip); exists {
		t.Fatalf("expected entry to be cleared on auth success")
	}
}

func TestIPAllowed(t *testing.T) {
	list := []string{"127.0.0.1", "10.0.0.0/8"}
	if !ipAllowed(list, "127.0.0.1") {
		t.Fatal("expected exact IP to be allowed")
	}
	if !ipAllowed(list, "10.1.2.3") {
		t.Fatal("expected CIDR IP to be allowed")
	}
	if ipAllowed(list, "192.168.1.1") {
		t.Fatal("expected unlisted IP to be rejected")
	}
}

func TestMaskTokenAndConstantTimeEqual(t *testing.T) {
	tok := "0123456789abcdef0123456789abcdef"
	masked := maskToken(tok)
	if masked == tok || !strings.Contains(masked, "...") {
		t.Fatalf("unexpected masked token: %q", masked)
	}
	if maskToken("short") != "***" {
		t.Fatalf("expected *** for short token")
	}
	if !constantTimeEqual(tok, tok) {
		t.Fatal("expected equal tokens to match")
	}
	if constantTimeEqual(tok, "different") {
		t.Fatal("expected different tokens not to match")
	}
}

func TestOversizedAuthFrameRejected(t *testing.T) {
	cfg := defaultConfig()
	cfg.Token = "secret-token"
	sv := NewServer(cfg, log.New(io.Discard, "", 0))

	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	go sv.handle(serverConn)

	// Send more than maxRequestBytes without a newline.
	go func() {
		chunk := strings.Repeat("x", 64*1024)
		for i := 0; i < (maxRequestBytes/(64*1024))+2; i++ {
			if _, err := clientConn.Write([]byte(chunk)); err != nil {
				return
			}
		}
	}()

	_ = clientConn.SetReadDeadline(time.Now().Add(3 * time.Second))
	line, err := bufio.NewReader(clientConn).ReadString('\n')
	if err != nil {
		t.Fatalf("expected auth_failed json, got err: %v", err)
	}
	var msg map[string]any
	if err := json.Unmarshal([]byte(line), &msg); err != nil {
		t.Fatalf("invalid json: %v (%q)", err, line)
	}
	if msg["type"] != "auth_failed" {
		t.Fatalf("expected auth_failed, got %v", msg)
	}
}

func TestExecPowerShellFixes(t *testing.T) {
	cfg := defaultConfig()
	cfg.Token = "test-token"
	cfg.Shell = "pwsh"
	cfg.MaxOutputBytes = 200
	sv := NewServer(cfg, log.New(io.Discard, "", 0))
	if err := sv.StartShell(); err != nil {
		t.Skipf("pwsh unavailable: %v", err)
	}
	defer sv.Shutdown()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		sv.handle(conn)
	}()

	conn, err := net.DialTimeout("tcp", ln.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	r := bufio.NewReader(conn)
	send := func(v any) {
		b, _ := json.Marshal(v)
		_, _ = conn.Write(append(b, '\n'))
	}
	recv := func() map[string]any {
		_ = conn.SetReadDeadline(time.Now().Add(15 * time.Second))
		line, err := r.ReadString('\n')
		if err != nil {
			t.Fatalf("recv: %v", err)
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatalf("unmarshal %q: %v", line, err)
		}
		return m
	}
	runExec := func(cmd string) (map[string]any, string) {
		send(map[string]any{"type": "exec", "cmd": cmd, "timeout": 15})
		var out strings.Builder
		for {
			m := recv()
			if m["type"] == "chunk" {
				out.WriteString(m["data"].(string))
			} else {
				return m, out.String()
			}
		}
	}

	send(map[string]any{"type": "auth", "token": cfg.Token})
	if m := recv(); m["type"] != "auth_ok" {
		t.Fatalf("auth failed: %v", m)
	}

	// 1. Stale $LASTEXITCODE reset.
	res, _ := runExec("cmd /c exit 42")
	if res["exit_code"].(float64) != 42 {
		t.Fatalf("expected exit_code 42, got %v", res)
	}
	res, out := runExec("Write-Output 'clean-after-fail'")
	if res["exit_code"].(float64) != 0 || !strings.Contains(out, "clean-after-fail") {
		t.Fatalf("stale LASTEXITCODE? res=%v out=%q", res, out)
	}

	// 2. CWD updated and reported by info.
	_, _ = runExec("Set-Location $env:TEMP")
	send(map[string]any{"type": "info"})
	info := recv()
	if cwd, _ := info["cwd"].(string); !strings.Contains(strings.ToUpper(cwd), "TEMP") {
		t.Fatalf("expected info.cwd to contain TEMP, got %v", info)
	}

	// 3. Total output truncation across multiple short lines.
	res, _ = runExec("1..40 | ForEach-Object { 'line-' + $_ + '-0123456789' }")
	if tr, _ := res["truncated"].(bool); !tr {
		t.Fatalf("expected truncated=true when total output exceeds %d bytes, got %v", cfg.MaxOutputBytes, res)
	}

	// 4. Synchronous kill: immediate exec after killed succeeds.
	send(map[string]any{"type": "kill"})
	if m := recv(); m["type"] != "killed" {
		t.Fatalf("expected killed, got %v", m)
	}
	res, out = runExec("Write-Output 'sync-restart-ok'")
	if res["exit_code"].(float64) != 0 || !strings.Contains(out, "sync-restart-ok") {
		t.Fatalf("expected immediate exec after kill to succeed, res=%v out=%q", res, out)
	}
}

func TestDefaultArgsForShell(t *testing.T) {
	psArgs := []string{"-NoLogo", "-NoProfile", "-NonInteractive"}
	if got := defaultArgsForShell("cmd", psArgs); len(got) != 1 || got[0] != "/Q" {
		t.Fatalf("expected cmd to replace PS args with [/Q], got %v", got)
	}
	if got := defaultArgsForShell("powershell", nil); len(got) != 3 || got[0] != "-NoLogo" {
		t.Fatalf("expected default PS args, got %v", got)
	}
	if _, _, _, err := resolveShell("nonexistent-shell-xyz", nil); err == nil {
		t.Fatal("expected error for unknown shell")
	}
}

func TestHTTPHandlerAuthAndExec(t *testing.T) {
	cfg := defaultConfig()
	cfg.Token = "http-secret-token"
	cfg.Shell = "pwsh"
	if resolved, args, _, err := resolveShell(cfg.Shell, cfg.ShellArgs); err == nil {
		cfg.Shell = resolved
		cfg.ShellArgs = args
	}

	sv := NewServer(cfg, log.New(io.Discard, "", 0))
	if err := sv.StartShell(); err != nil {
		t.Skipf("shell unavailable: %v", err)
	}
	defer sv.Shutdown()

	h := sv.HTTPHandler()

	// 1. /health is public and exposes no sensitive info.
	req := httptest.NewRequest(http.MethodGet, "/health", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"ok":true`) {
		t.Fatalf("unexpected /health response: %d %s", rec.Code, rec.Body.String())
	}

	// 2. Protected routes return 401 when unauthenticated.
	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, "/ping"},
		{http.MethodGet, "/info"},
		{http.MethodPost, "/exec"},
		{http.MethodPost, "/kill"},
	} {
		req = httptest.NewRequest(tc.method, tc.path, strings.NewReader(`{}`))
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401 for %s %s without token, got %d", tc.method, tc.path, rec.Code)
		}
	}

	// 3. Bearer token works on /ping and /info.
	req = httptest.NewRequest(http.MethodGet, "/ping", nil)
	req.Header.Set("Authorization", "Bearer "+cfg.Token)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"pong"`) {
		t.Fatalf("unexpected /ping response: %d %s", rec.Code, rec.Body.String())
	}

	// 4. X-WR-Token header works on /exec.
	req = httptest.NewRequest(http.MethodPost, "/exec", strings.NewReader(`{"cmd":"Write-Output 'hello-http'","timeout":15}`))
	req.Header.Set("X-WR-Token", cfg.Token)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 from /exec, got %d %s", rec.Code, rec.Body.String())
	}
	var res httpExecResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
		t.Fatalf("invalid json from /exec: %v (%s)", err, rec.Body.String())
	}
	if res.ExitCode != 0 || !strings.Contains(res.Stdout, "hello-http") || res.CWD == "" {
		t.Fatalf("unexpected /exec result: %+v", res)
	}

	// 5. Wrong HTTP method on /exec returns 405 after auth.
	req = httptest.NewRequest(http.MethodGet, "/exec", nil)
	req.Header.Set("Authorization", "Bearer "+cfg.Token)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 for GET /exec, got %d", rec.Code)
	}
}
