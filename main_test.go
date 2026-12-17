// Tests for httptrace: command line, help and version output, and per-hop timings, redirects, headers and TLS against local test servers.
//
// Copyright (c) 2026 S-Tech Solutions — https://stech-sol.com
// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// runCLI runs the tool in-process, exactly as the binary would with args.
func runCLI(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code = run(args, &out, &errOut)
	return code, out.String(), errOut.String()
}

func assertContains(t *testing.T, got string, wants ...string) {
	t.Helper()
	for _, want := range wants {
		if !strings.Contains(got, want) {
			t.Errorf("output does not contain %q:\n%s", want, got)
		}
	}
}

// recorded is what a test server saw for one request.
type recorded struct {
	method string
	host   string
	header http.Header
	body   string
}

// recorder is a test server that remembers every request it receives.
type recorder struct {
	mu   sync.Mutex
	reqs []recorded
}

func (rec *recorder) wrap(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		rec.mu.Lock()
		rec.reqs = append(rec.reqs, recorded{r.Method, r.Host, r.Header.Clone(), string(body)})
		rec.mu.Unlock()
		next(w, r)
	}
}

func (rec *recorder) all() []recorded {
	rec.mu.Lock()
	defer rec.mu.Unlock()
	return append([]recorded(nil), rec.reqs...)
}

func newServer(t *testing.T, h http.HandlerFunc) (*httptest.Server, *recorder) {
	t.Helper()
	rec := &recorder{}
	srv := httptest.NewServer(rec.wrap(h))
	t.Cleanup(srv.Close)
	return srv, rec
}

func hello(w http.ResponseWriter, r *http.Request) {
	_, _ = w.Write([]byte("Hello, world!"))
}

func decodeJSON(t *testing.T, out string) []HopResult {
	t.Helper()
	var hops []HopResult
	if err := json.Unmarshal([]byte(out), &hops); err != nil {
		t.Fatalf("output is not JSON: %v\n%s", err, out)
	}
	return hops
}

// wantBanner is the exact output of httptrace --version.
const wantBanner = `==> S-Tech Labs / httptrace v0.2.1 <==

  Description:  HTTP request path tracer with a waterfall timing diagram. DNS, TCP, TLS, redirects — all measured.
  Repo:         https://github.com/s-tech-labs/httptrace
  License:      MIT
  Copyright:    (c) 2026 S-Tech Solutions — https://stech-sol.com

  Part of S-Tech Labs — https://labs.stech-sol.com
`

// httptrace --version (or -V) prints the licence banner and exits 0.
func TestVersionFlags(t *testing.T) {
	if Version != "v0.2.1" {
		t.Fatalf("Version = %q, want v0.2.1", Version)
	}
	for _, flag := range []string{"--version", "-V"} {
		code, out, errOut := runCLI(t, flag)
		if code != 0 || errOut != "" {
			t.Fatalf("%s: exit code = %d, stderr = %q; want 0 and no stderr", flag, code, errOut)
		}
		if out != wantBanner {
			t.Errorf("%s printed:\n%s\nwant:\n%s", flag, out, wantBanner)
		}
	}
}

// httptrace --help (or -h) lists every option with its short form, the examples
// from the website and the exit codes, in the house layout.
func TestHelpFlags(t *testing.T) {
	for _, flag := range []string{"--help", "-h"} {
		code, out, errOut := runCLI(t, flag)
		if code != 0 || errOut != "" {
			t.Fatalf("%s: exit code = %d, stderr = %q; want 0 and no stderr", flag, code, errOut)
		}
		first := "httptrace v0.2.1 — HTTP request path tracer with a waterfall timing diagram. DNS, TCP, TLS, redirects — all measured.\n\n"
		if !strings.HasPrefix(out, first) {
			t.Errorf("%s: help does not start with %q:\n%s", flag, first, out)
		}
		for _, want := range []string{
			"\nUsage:\n  ",
			"\nOptions:\n",
			"\n  -V, --version ",
			"\n  -X, --method ",
			"\n  -H, --header ",
			"\n  -d, --data ",
			"\n  -k, --insecure ",
			"\n  -t, --timeout ",
			"\n  -m, --max-hops ",
			"\n  -j, --json ",
			"\n  -h, --help ",
			"\nExamples:\n",
			"\n  httptrace https://example.com/api\n",
			"\n  httptrace --method POST --header 'Authorization: Bearer <token>' --data '{\"ping\":true}' https://api.example.com\n",
			"\nExit status:\n",
			"\n  2  Usage error (bad option or argument)\n",
		} {
			if !strings.Contains(out, want) {
				t.Errorf("%s: help does not contain %q:\n%s", flag, want, out)
			}
		}
		last := 0
		for _, section := range []string{"\nUsage:\n", "\nOptions:\n", "\nExamples:\n", "\nExit status:\n", "\nManual: "} {
			i := strings.Index(out, section)
			if i < last {
				t.Errorf("%s: section %q is missing or out of order", flag, strings.TrimSpace(section))
			}
			last = i
		}
		if !strings.HasSuffix(out, "\n\nManual: https://labs.stech-sol.com/tools/httptrace\n") {
			t.Errorf("%s: help does not end with the Manual line:\n%s", flag, out)
		}
	}
}

// Mistakes on the command line print "httptrace: <message>" and a hint on
// stderr, nothing on stdout, and exit 2.
func TestUsageErrors(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"--bogus", "http://127.0.0.1:1"}, "unknown option --bogus"},
		{[]string{"-Z", "http://127.0.0.1:1"}, "unknown option -Z"},
		{[]string{"http://127.0.0.1:1", "--timeout"}, "option --timeout needs a value"},
		{[]string{"-t", "soon", "http://127.0.0.1:1"}, `invalid value "soon" for -t`},
		{[]string{"--json=maybe", "http://127.0.0.1:1"}, `invalid value "maybe" for --json`},
		{[]string{"-H", "NoColonHere", "http://127.0.0.1:1"}, `invalid value "NoColonHere" for -H: want "Name: value"`},
		{[]string{}, "missing URL"},
		{[]string{"http://127.0.0.1:1", "http://127.0.0.1:2"}, `unexpected argument "http://127.0.0.1:2"`},
		{[]string{"--timeout", "0", "http://127.0.0.1:1"}, "--timeout must be at least 1 second"},
		{[]string{"--max-hops", "-1", "http://127.0.0.1:1"}, "--max-hops cannot be negative"},
	} {
		code, out, errOut := runCLI(t, tc.args...)
		if code != 2 {
			t.Errorf("%q: exit code = %d, want 2", tc.args, code)
		}
		if out != "" {
			t.Errorf("%q: unexpected stdout %q", tc.args, out)
		}
		want := "httptrace: " + tc.want
		if !strings.HasPrefix(errOut, want) || !strings.HasSuffix(errOut, "\nRun 'httptrace --help' for usage.\n") {
			t.Errorf("%q: stderr = %q, want %q and the --help hint", tc.args, errOut, want)
		}
	}
}

// flagMessage words the flag package's errors with the documented spelling.
func TestFlagMessage(t *testing.T) {
	for in, want := range map[string]string{
		"flag provided but not defined: -nope":                 "unknown option --nope",
		"flag provided but not defined: -n":                    "unknown option -n",
		"flag needs an argument: -x":                           "option -x needs a value",
		"bad flag syntax: ---x":                                "invalid option ---x",
		`invalid value "x" for flag -count: parse error`:       `invalid value "x" for --count`,
		`invalid value "9e99" for flag -n: value out of range`: `invalid value "9e99" for -n: value out of range`,
		`invalid boolean value "2" for -q: parse error`:        `invalid value "2" for -q`,
		`invalid value "a: for flag -b" for flag -c: bad`:      `invalid value "a: for flag -b" for -c: bad`,
		"something else":                                       "something else",
	} {
		if got := flagMessage(errors.New(in)); got != want {
			t.Errorf("flagMessage(%q) = %q, want %q", in, got, want)
		}
	}
}

// httptrace http://host/path prints one waterfall per hop.
func TestWaterfallForSingleRequest(t *testing.T) {
	srv, _ := newServer(t, hello)
	code, out, errOut := runCLI(t, srv.URL+"/api")
	if code != 0 {
		t.Fatalf("exit code = %d, stderr: %s", code, errOut)
	}
	assertContains(t, out, srv.URL+"/api", "DNS", "127.0.0.1", "TCP Connect", "HTTP Request", "← 200", "13 B")
	if strings.Contains(out, "TLS Handshake") {
		t.Errorf("plain HTTP should have no TLS line:\n%s", out)
	}
}

// httptrace --method POST https://... and httptrace -X head ...
func TestMethodFlags(t *testing.T) {
	srv, rec := newServer(t, hello)
	if code, _, errOut := runCLI(t, "--method", "POST", srv.URL); code != 0 {
		t.Fatalf("--method POST: exit %d: %s", code, errOut)
	}
	if code, _, errOut := runCLI(t, "-X", "head", srv.URL); code != 0 {
		t.Fatalf("-X head: exit %d: %s", code, errOut)
	}
	reqs := rec.all()
	if len(reqs) != 2 || reqs[0].method != "POST" || reqs[1].method != "HEAD" {
		t.Fatalf("server saw %+v, want POST then HEAD", reqs)
	}
}

// httptrace --header 'Authorization: Bearer <token>' -H 'X-Trace: 1' ...
func TestHeaderFlagIsRepeatable(t *testing.T) {
	srv, rec := newServer(t, hello)
	code, _, errOut := runCLI(t,
		"--header", "Authorization: Bearer secret-token",
		"-H", "X-Trace: 1",
		"-H", "Accept: text/html, application/json",
		srv.URL)
	if code != 0 {
		t.Fatalf("exit code = %d, stderr: %s", code, errOut)
	}
	h := rec.all()[0].header
	if got := h.Get("Authorization"); got != "Bearer secret-token" {
		t.Errorf("Authorization = %q", got)
	}
	if got := h.Get("X-Trace"); got != "1" {
		t.Errorf("X-Trace = %q", got)
	}
	if got := h.Get("Accept"); got != "text/html, application/json" {
		t.Errorf("Accept = %q (commas must not split headers)", got)
	}
	if got := h.Get("User-Agent"); got != "httptrace/0.2.1" {
		t.Errorf("User-Agent = %q", got)
	}
}

func TestHostHeaderOverride(t *testing.T) {
	srv, rec := newServer(t, hello)
	if code, _, errOut := runCLI(t, "-H", "Host: api.example.test", srv.URL); code != 0 {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	if got := rec.all()[0].host; got != "api.example.test" {
		t.Errorf("Host = %q, want api.example.test", got)
	}
}

func TestMalformedHeaderIsRejected(t *testing.T) {
	code, _, errOut := runCLI(t, "-H", "NoColonHere", "http://127.0.0.1:1")
	if code != 2 {
		t.Fatalf("exit code = %d, want 2", code)
	}
	assertContains(t, errOut, "Name: value")
}

// httptrace --data '{"name":"x"}' https://... sends a POST with that body.
func TestDataFlagSendsBody(t *testing.T) {
	srv, rec := newServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusCreated)
	})
	if code, _, errOut := runCLI(t, "--data", `{"name":"x"}`, "-H", "Content-Type: application/json", srv.URL); code != 0 {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	if code, _, errOut := runCLI(t, "-X", "PUT", "-d", "v=2", srv.URL); code != 0 {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	reqs := rec.all()
	if reqs[0].method != "POST" || reqs[0].body != `{"name":"x"}` || reqs[0].header.Get("Content-Type") != "application/json" {
		t.Errorf("first request = %+v", reqs[0])
	}
	if reqs[1].method != "PUT" || reqs[1].body != "v=2" {
		t.Errorf("second request = %+v", reqs[1])
	}
}

// Flags may follow the URL: httptrace https://example.com --json
func TestFlagsAfterURL(t *testing.T) {
	srv, _ := newServer(t, hello)
	code, out, errOut := runCLI(t, srv.URL, "--json")
	if code != 0 {
		t.Fatalf("exit code = %d, stderr: %s", code, errOut)
	}
	hops := decodeJSON(t, out)
	if len(hops) != 1 || hops[0].StatusCode != 200 {
		t.Errorf("hops = %+v", hops)
	}
}

// httptrace --json / -j prints machine-readable hops.
func TestJSONOutput(t *testing.T) {
	srv, _ := newServer(t, hello)
	for _, flag := range []string{"--json", "-j"} {
		code, out, errOut := runCLI(t, flag, srv.URL)
		if code != 0 {
			t.Fatalf("%s: exit code = %d, stderr: %s", flag, code, errOut)
		}
		hops := decodeJSON(t, out)
		if len(hops) != 1 {
			t.Fatalf("%s: got %d hops", flag, len(hops))
		}
		h := hops[0]
		if h.URL != srv.URL || h.StatusCode != 200 || h.BodySize != 13 || h.DNS.Value != "127.0.0.1" || h.Error != "" {
			t.Errorf("%s: hop = %+v", flag, h)
		}
	}
}

// redirectChain serves /a -> 302 /b -> 301 /c -> 200.
func redirectChain(t *testing.T) (*httptest.Server, *recorder) {
	return newServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/a":
			http.Redirect(w, r, "/b", http.StatusFound)
		case "/b":
			http.Redirect(w, r, "/c", http.StatusMovedPermanently)
		default:
			_, _ = w.Write([]byte("done"))
		}
	})
}

func TestRedirectsAreTracedPerHop(t *testing.T) {
	srv, rec := redirectChain(t)
	code, out, errOut := runCLI(t, "-j", srv.URL+"/a")
	if code != 0 {
		t.Fatalf("exit code = %d, stderr: %s", code, errOut)
	}
	hops := decodeJSON(t, out)
	want := []struct {
		path string
		code int
	}{{"/a", 302}, {"/b", 301}, {"/c", 200}}
	if len(hops) != len(want) {
		t.Fatalf("got %d hops, want %d: %+v", len(hops), len(want), hops)
	}
	for i, w := range want {
		if hops[i].URL != srv.URL+w.path || hops[i].StatusCode != w.code {
			t.Errorf("hop %d = %s %d, want %s %d", i, hops[i].URL, hops[i].StatusCode, srv.URL+w.path, w.code)
		}
	}
	if strings.Contains(hops[0].DNS.Value, "(cached)") || !strings.Contains(hops[1].DNS.Value, "(cached)") {
		t.Errorf("DNS should be cached after the first hop: %q, %q", hops[0].DNS.Value, hops[1].DNS.Value)
	}
	if n := len(rec.all()); n != 3 {
		t.Errorf("server saw %d requests, want 3", n)
	}

	_, text, _ := runCLI(t, srv.URL+"/a")
	assertContains(t, text, "← 302", "→ "+srv.URL+"/b", "← 301", "→ "+srv.URL+"/c", "← 200")
}

// httptrace --max-hops 1 / -m 0 limits how many redirects are followed.
func TestMaxHops(t *testing.T) {
	srv, _ := redirectChain(t)

	code, out, errOut := runCLI(t, "--max-hops", "1", "-j", srv.URL+"/a")
	if code != 0 {
		t.Fatalf("exit code = %d, stderr: %s", code, errOut)
	}
	if hops := decodeJSON(t, out); len(hops) != 2 || hops[1].StatusCode != 301 {
		t.Errorf("--max-hops 1: hops = %+v", hops)
	}
	assertContains(t, errOut, "stopped after 1 redirect")

	_, out, _ = runCLI(t, "-m", "0", "-j", srv.URL+"/a")
	if hops := decodeJSON(t, out); len(hops) != 1 || hops[0].StatusCode != 302 {
		t.Errorf("-m 0: hops = %+v", hops)
	}

	if code, _, _ := runCLI(t, "-m", "-1", srv.URL); code != 2 {
		t.Errorf("negative --max-hops: exit code = %d, want 2", code)
	}
}

func TestRedirectMethodRules(t *testing.T) {
	srv, rec := newServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/see-other":
			http.Redirect(w, r, "/done", http.StatusSeeOther)
		case "/temporary":
			http.Redirect(w, r, "/done", http.StatusTemporaryRedirect)
		}
	})
	runCLI(t, "-d", "payload", srv.URL+"/see-other")
	runCLI(t, "-d", "payload", srv.URL+"/temporary")
	reqs := rec.all()
	if len(reqs) != 4 {
		t.Fatalf("server saw %d requests, want 4", len(reqs))
	}
	if reqs[1].method != "GET" || reqs[1].body != "" {
		t.Errorf("after 303: %s with body %q, want GET without body", reqs[1].method, reqs[1].body)
	}
	if reqs[3].method != "POST" || reqs[3].body != "payload" {
		t.Errorf("after 307: %s with body %q, want POST with body", reqs[3].method, reqs[3].body)
	}
}

func TestCredentialsAreNotSentToAnotherHost(t *testing.T) {
	other, otherRec := newServer(t, hello)
	_, port, _ := net.SplitHostPort(strings.TrimPrefix(other.URL, "http://"))
	// Same server, but reached as "localhost" instead of 127.0.0.1.
	elsewhere := "http://localhost:" + port + "/landing"
	origin, _ := newServer(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, elsewhere, http.StatusFound)
	})

	code, _, errOut := runCLI(t,
		"-H", "Authorization: Bearer secret-token",
		"-H", "Cookie: session=1",
		"-H", "X-Trace: 1",
		origin.URL)
	if code != 0 {
		t.Fatalf("exit code = %d, stderr: %s", code, errOut)
	}
	reqs := otherRec.all()
	if len(reqs) != 1 {
		t.Fatalf("redirect target saw %d requests, want 1", len(reqs))
	}
	if reqs[0].header.Get("Authorization") != "" || reqs[0].header.Get("Cookie") != "" {
		t.Errorf("credentials leaked across hosts: %v", reqs[0].header)
	}
	if reqs[0].header.Get("X-Trace") != "1" {
		t.Errorf("non-sensitive header was dropped: %v", reqs[0].header)
	}
}

// newTLSServer starts an HTTPS server with a self-signed certificate.
func newTLSServer(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(hello))
	srv.Config.ErrorLog = log.New(io.Discard, "", 0) // rejected handshakes are expected
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

// httptrace --insecure / -k accepts a self-signed certificate.
func TestInsecureFlag(t *testing.T) {
	srv := newTLSServer(t)

	code, out, _ := runCLI(t, srv.URL)
	if code != 1 {
		t.Fatalf("without -k: exit code = %d, want 1", code)
	}
	assertContains(t, out, "TLS handshake failed", "certificate")

	for _, flag := range []string{"--insecure", "-k"} {
		code, out, errOut := runCLI(t, flag, srv.URL)
		if code != 0 {
			t.Fatalf("%s: exit code = %d, stderr: %s", flag, code, errOut)
		}
		assertContains(t, out, "TLS Handshake", "TLSv1.3", "← 200")
	}
}

// A URL without a scheme is treated as https.
func TestSchemeDefaultsToHTTPS(t *testing.T) {
	srv := newTLSServer(t)
	hostPort := strings.TrimPrefix(srv.URL, "https://")
	code, out, errOut := runCLI(t, "-k", "-j", hostPort)
	if code != 0 {
		t.Fatalf("exit code = %d, stderr: %s", code, errOut)
	}
	hops := decodeJSON(t, out)
	if hops[0].URL != "https://"+hostPort || hops[0].TLS.Version == "" {
		t.Errorf("hop = %+v", hops[0])
	}
}

func TestUnsupportedSchemeAndBadURL(t *testing.T) {
	code, _, errOut := runCLI(t, "ftp://example.com/file")
	if code != 1 {
		t.Fatalf("exit code = %d, want 1", code)
	}
	assertContains(t, errOut, "only http and https")

	if _, err := traceURL("://invalid-url", options{timeout: time.Second}); err == nil || !strings.Contains(err.Error(), "invalid URL") {
		t.Errorf("traceURL(://invalid-url) error = %v, want invalid URL", err)
	}
}

// httptrace --timeout 1 / -t 1 bounds each hop.
func TestTimeoutFlag(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer srv.Close()
	defer close(release)

	for _, flag := range []string{"--timeout", "-t"} {
		start := time.Now()
		code, out, _ := runCLI(t, flag, "1", srv.URL)
		if code != 1 {
			t.Fatalf("%s: exit code = %d, want 1", flag, code)
		}
		assertContains(t, out, "HTTP request failed: timed out after 1s")
		if elapsed := time.Since(start); elapsed > 5*time.Second {
			t.Errorf("%s: took %v", flag, elapsed)
		}
	}

	if code, _, _ := runCLI(t, "-t", "0", srv.URL); code != 2 {
		t.Errorf("-t 0: exit code = %d, want 2", code)
	}
}

// A server that accepts TCP but never answers the TLS handshake must not hang.
func TestTLSHandshakeTimeout(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var conns []net.Conn
	var mu sync.Mutex
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, c)
			mu.Unlock()
		}
	}()
	defer func() {
		mu.Lock()
		for _, c := range conns {
			c.Close()
		}
		mu.Unlock()
	}()

	start := time.Now()
	code, out, _ := runCLI(t, "-t", "1", "https://"+ln.Addr().String())
	if code != 1 {
		t.Fatalf("exit code = %d, want 1", code)
	}
	assertContains(t, out, "TLS handshake failed: timed out after 1s")
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Errorf("took %v", elapsed)
	}
}

func TestConnectionRefused(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()

	code, out, _ := runCLI(t, "http://"+addr)
	if code != 1 {
		t.Fatalf("exit code = %d, want 1", code)
	}
	assertContains(t, out, "ERROR", "TCP connect failed", "refused")
}

func TestBodyIsCountedNotBuffered(t *testing.T) {
	const size = 5 << 20
	srv, _ := newServer(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(make([]byte, size))
	})
	code, out, errOut := runCLI(t, srv.URL)
	if code != 0 {
		t.Fatalf("exit code = %d, stderr: %s", code, errOut)
	}
	assertContains(t, out, "← 200  5120.0 KB")
}

func TestTraceURLWithoutHeaders(t *testing.T) {
	srv, _ := newServer(t, hello)
	hops, err := traceURL(srv.URL, options{method: "GET", timeout: 5 * time.Second, maxHops: 5})
	if err != nil || len(hops) != 1 || hops[0].StatusCode != 200 {
		t.Fatalf("traceURL = %+v, %v", hops, err)
	}
}

func TestDNSCache(t *testing.T) {
	tr := newTracer(options{})
	first, addrs, err := tr.resolveDNS(context.Background(), "127.0.0.1")
	if err != nil || len(addrs) == 0 {
		t.Fatalf("resolveDNS: %v", err)
	}
	if strings.Contains(first.Value, "(cached)") {
		t.Errorf("first lookup should not be cached: %q", first.Value)
	}
	second, _, _ := tr.resolveDNS(context.Background(), "127.0.0.1")
	if second.Value != "127.0.0.1 (cached)" {
		t.Errorf("second lookup = %q, want cached", second.Value)
	}
}

func TestTLSVersionStr(t *testing.T) {
	tests := []struct {
		ver  uint16
		want string
	}{
		{0x0301, "TLSv1.0"},
		{0x0302, "TLSv1.1"},
		{0x0303, "TLSv1.2"},
		{0x0304, "TLSv1.3"},
		{0x0000, "TLSv0x0000"},
		{0xFFFF, "TLSv0xFFFF"},
	}
	for _, tt := range tests {
		if got := tlsVersionStr(tt.ver); got != tt.want {
			t.Errorf("tlsVersionStr(0x%04X) = %q, want %q", tt.ver, got, tt.want)
		}
	}
}

func TestFormatDuration(t *testing.T) {
	tests := []struct {
		d    time.Duration
		want string
	}{
		{0, "0ms"},
		{500 * time.Nanosecond, "0ms"},
		{1 * time.Microsecond, "1µs"},
		{999 * time.Microsecond, "999µs"},
		{1 * time.Millisecond, "1ms"},
		{2 * time.Second, "2000ms"},
	}
	for _, tt := range tests {
		if got := formatDuration(tt.d); got != tt.want {
			t.Errorf("formatDuration(%v) = %q, want %q", tt.d, got, tt.want)
		}
	}
}

func TestPrintWaterfallLayout(t *testing.T) {
	hop := HopResult{
		URL:        "https://example.com/",
		StatusCode: 301,
		DNS:        timedResult{Duration: 12 * time.Millisecond, Value: "93.184.216.34"},
		TCPConnect: timedResult{Duration: 20 * time.Millisecond},
	}
	hop.TLS.Duration = 30 * time.Millisecond
	hop.TLS.Version = "TLSv1.3"
	hop.HTTP.Duration = 40 * time.Millisecond
	final := HopResult{URL: "https://www.example.com/", StatusCode: 200, BodySize: 1536}
	failed := HopResult{URL: "https://down.example.com", Error: "TCP connect failed: connection refused"}

	var buf bytes.Buffer
	printWaterfall(&buf, []HopResult{hop, final, failed})
	out := buf.String()

	assertContains(t, out,
		"https://example.com\n",
		"DNS"+reset+"12ms    93.184.216.34",
		"TCP Connect"+reset+"20ms",
		"TLS Handshake"+reset+"30ms    TLSv1.3",
		"HTTP Request"+reset+"40ms",
		"← 301"+reset+"  → https://www.example.com/",
		"← 200  1.5 KB",
		"ERROR"+reset+" TCP connect failed: connection refused",
	)
}

func TestDisplayURL(t *testing.T) {
	tests := map[string]string{
		"https://example.com/":     "https://example.com",
		"https://example.com":      "https://example.com",
		"https://example.com/api/": "https://example.com/api/",
		"https://example.com/?q=1": "https://example.com/?q=1",
		"http://127.0.0.1:8080/":   "http://127.0.0.1:8080",
	}
	for in, want := range tests {
		if got := displayURL(in); got != want {
			t.Errorf("displayURL(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestHeaderFlagsValue(t *testing.T) {
	var h headerFlags
	for _, v := range []string{"A: 1", "B:2"} {
		if err := h.Set(v); err != nil {
			t.Fatalf("Set(%q): %v", v, err)
		}
	}
	for _, bad := range []string{"novalue", ": empty-name"} {
		if err := h.Set(bad); err == nil {
			t.Errorf("Set(%q) should fail", bad)
		}
	}
	if h.String() != "A: 1, B:2" {
		t.Errorf("String() = %q", h.String())
	}
}
