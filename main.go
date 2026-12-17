// httptrace — HTTP request path tracer with a waterfall timing diagram. DNS, TCP, TLS, redirects — all measured.
//
// Copyright (c) 2026 S-Tech Solutions — https://stech-sol.com
// SPDX-License-Identifier: MIT
// https://github.com/s-tech-labs/httptrace · https://labs.stech-sol.com/tools/httptrace

// Command httptrace traces an HTTP request through its redirects and prints
// the DNS, TCP, TLS and HTTP timings of every hop as a waterfall.
package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	colorCyan   = "\033[36m"
	colorYellow = "\033[33m"
	colorBlue   = "\033[34m"
	colorGreen  = "\033[32m"
	colorRed    = "\033[31m"
	reset       = "\033[0m"
)

type HopResult struct {
	URL        string
	StatusCode int
	BodySize   int64
	DNS        timedResult
	TCPConnect timedResult
	TLS        struct {
		Duration time.Duration
		Version  string
	}
	HTTP struct {
		Duration time.Duration
	}
	Error string
}

type timedResult struct {
	Duration time.Duration
	Value    string
}

const (
	toolName    = "httptrace"
	description = "HTTP request path tracer with a waterfall timing diagram. DNS, TCP, TLS, redirects — all measured."
)

// Version is the release version; the banner, help and User-Agent use it.
var Version = "v0.2.1"

// options holds the request settings shared by every hop.
type options struct {
	method   string
	header   http.Header
	host     string // Host header override, if given
	body     *string
	insecure bool
	timeout  time.Duration
	maxHops  int
}

// sensitiveHeaders are not forwarded when a redirect leaves the original host.
var sensitiveHeaders = []string{"Authorization", "Cookie", "Proxy-Authorization"}

type dnsEntry struct {
	duration time.Duration
	addrs    []string
}

// tracer follows one request through its redirects. DNS answers are cached
// for the run, so a hop back to a known host is marked as cached.
type tracer struct {
	opts     options
	dnsCache map[string]dnsEntry
}

func newTracer(opts options) *tracer {
	return &tracer{opts: opts, dnsCache: make(map[string]dnsEntry)}
}

func (t *tracer) resolveDNS(ctx context.Context, hostname string) (timedResult, []string, error) {
	if cached, ok := t.dnsCache[hostname]; ok {
		return timedResult{Duration: cached.duration, Value: cached.addrs[0] + " (cached)"}, cached.addrs, nil
	}
	start := time.Now()
	addrs, err := net.DefaultResolver.LookupHost(ctx, hostname)
	elapsed := time.Since(start)
	if err == nil && len(addrs) == 0 {
		err = fmt.Errorf("no addresses for %s", hostname)
	}
	if err != nil {
		return timedResult{Duration: elapsed, Value: "ERROR: " + err.Error()}, nil, err
	}
	t.dnsCache[hostname] = dnsEntry{duration: elapsed, addrs: addrs}
	return timedResult{Duration: elapsed, Value: addrs[0]}, addrs, nil
}

func tlsVersionStr(ver uint16) string {
	switch ver {
	case tls.VersionTLS10:
		return "TLSv1.0"
	case tls.VersionTLS11:
		return "TLSv1.1"
	case tls.VersionTLS12:
		return "TLSv1.2"
	case tls.VersionTLS13:
		return "TLSv1.3"
	default:
		return fmt.Sprintf("TLSv0x%04X", ver)
	}
}

// parseTarget validates a URL given on the command line or in a Location header.
func parseTarget(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid URL: %v", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("invalid URL %q: only http and https are supported", raw)
	}
	if u.Hostname() == "" {
		return nil, fmt.Errorf("invalid URL %q: missing host", raw)
	}
	return u, nil
}

// traceURL requests targetURL and follows up to opts.maxHops redirects
// itself, so every hop gets its own DNS, TCP, TLS and HTTP timings.
func traceURL(targetURL string, opts options) ([]HopResult, error) {
	results := []HopResult{}
	current, err := parseTarget(targetURL)
	if err != nil {
		return results, err
	}
	origin := current.Hostname()
	method := opts.method
	body := opts.body
	t := newTracer(opts)

	for hop := 0; hop <= opts.maxHops; hop++ {
		header := opts.header.Clone()
		host := opts.host
		if !strings.EqualFold(current.Hostname(), origin) {
			for _, h := range sensitiveHeaders {
				header.Del(h)
			}
			host = ""
		}

		result, location := t.traceHop(current, method, header, host, body)
		results = append(results, result)

		if result.Error != "" || !isRedirect(result.StatusCode) || location == "" {
			break
		}
		next, err := current.Parse(location)
		if err != nil {
			break
		}
		if next, err = parseTarget(next.String()); err != nil {
			break
		}
		// Same rules as browsers and net/http: 301/302/303 turn a request
		// with a body into a GET; 307/308 repeat it unchanged.
		switch result.StatusCode {
		case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther:
			if method != http.MethodGet && method != http.MethodHead {
				method = http.MethodGet
				body = nil
			}
		}
		current = next
	}

	return results, nil
}

func isRedirect(code int) bool {
	return code >= 300 && code < 400
}

// hopState records what happened during one hop. The transport calls the
// hooks from its own goroutines, so access goes through the mutex.
type hopState struct {
	mu         sync.Mutex
	connected  bool
	connect    time.Duration
	connectErr error
	tlsStarted bool
	tlsDone    bool
	tlsStart   time.Time
	tls        time.Duration
	tlsVersion string
	tlsErr     error
	gotConn    time.Time
}

func (t *tracer) traceHop(u *url.URL, method string, header http.Header, host string, body *string) (HopResult, string) {
	hop := HopResult{URL: u.String()}
	timeout := t.opts.timeout

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	hostname := u.Hostname()
	port := u.Port()
	if port == "" {
		if u.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}

	dns, addrs, err := t.resolveDNS(ctx, hostname)
	hop.DNS = dns
	if err != nil {
		hop.Error = "DNS lookup failed: " + describeErr(err, timeout)
		return hop, ""
	}

	var st hopState
	transport := &http.Transport{
		Proxy: nil,
		// Dial the addresses resolved above, so DNS time is not counted
		// again and the measured connect time is the TCP handshake only.
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			d := net.Dialer{Timeout: timeout}
			start := time.Now()
			var lastErr error
			for _, ip := range addrs {
				conn, err := d.DialContext(ctx, network, net.JoinHostPort(ip, port))
				if err == nil {
					st.mu.Lock()
					st.connected, st.connect = true, time.Since(start)
					st.mu.Unlock()
					return conn, nil
				}
				lastErr = err
			}
			st.mu.Lock()
			st.connectErr = lastErr
			st.mu.Unlock()
			return nil, lastErr
		},
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: t.opts.insecure, ServerName: hostname},
		TLSHandshakeTimeout: timeout,
		DisableKeepAlives:   true,
	}
	defer transport.CloseIdleConnections()

	trace := &httptrace.ClientTrace{
		TLSHandshakeStart: func() {
			st.mu.Lock()
			st.tlsStarted, st.tlsStart = true, time.Now()
			st.mu.Unlock()
		},
		TLSHandshakeDone: func(state tls.ConnectionState, err error) {
			st.mu.Lock()
			st.tlsDone, st.tls = true, time.Since(st.tlsStart)
			if err != nil {
				st.tlsErr = err
			} else {
				st.tlsVersion = tlsVersionStr(state.Version)
			}
			st.mu.Unlock()
		},
		GotConn: func(httptrace.GotConnInfo) {
			st.mu.Lock()
			st.gotConn = time.Now()
			st.mu.Unlock()
		},
	}

	client := &http.Client{
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	var reqBody io.Reader
	if body != nil {
		reqBody = strings.NewReader(*body)
	}
	req, err := http.NewRequestWithContext(httptrace.WithClientTrace(ctx, trace), method, u.String(), reqBody)
	if err != nil {
		hop.Error = fmt.Sprintf("request creation failed: %v", err)
		return hop, ""
	}
	if header != nil {
		req.Header = header
	}
	if req.Header.Get("User-Agent") == "" {
		req.Header.Set("User-Agent", "httptrace/"+strings.TrimPrefix(Version, "v"))
	}
	if host != "" {
		req.Host = host
	}

	resp, doErr := client.Do(req)
	var size int64
	var readErr error
	if doErr == nil {
		// Count the body without keeping it in memory.
		size, readErr = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
	end := time.Now()

	st.mu.Lock()
	defer st.mu.Unlock()
	hop.TCPConnect = timedResult{Duration: st.connect}
	if st.tlsDone {
		hop.TLS.Duration = st.tls
		hop.TLS.Version = st.tlsVersion
	}

	switch {
	case st.connectErr != nil:
		hop.Error = "TCP connect failed: " + describeErr(st.connectErr, timeout)
		return hop, ""
	case doErr != nil && !st.connected:
		hop.Error = "TCP connect failed: " + describeErr(doErr, timeout)
		return hop, ""
	case st.tlsErr != nil:
		hop.Error = "TLS handshake failed: " + describeErr(st.tlsErr, timeout)
		return hop, ""
	case doErr != nil && st.tlsStarted && !st.tlsDone:
		hop.Error = "TLS handshake failed: " + describeErr(doErr, timeout)
		return hop, ""
	case doErr != nil:
		hop.Error = "HTTP request failed: " + describeErr(doErr, timeout)
		return hop, ""
	}

	hop.HTTP.Duration = end.Sub(st.gotConn)
	hop.StatusCode = resp.StatusCode
	hop.BodySize = size
	if readErr != nil {
		hop.Error = "reading response body failed: " + describeErr(readErr, timeout)
		return hop, ""
	}
	return hop, resp.Header.Get("Location")
}

func describeErr(err error, timeout time.Duration) string {
	var netErr net.Error
	if errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &netErr) && netErr.Timeout()) {
		return fmt.Sprintf("timed out after %s", timeout)
	}
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		return urlErr.Err.Error()
	}
	return err.Error()
}

func formatDuration(d time.Duration) string {
	if d < time.Microsecond {
		return "0ms"
	}
	if d < time.Millisecond {
		return fmt.Sprintf("%.0fµs", float64(d.Microseconds()))
	}
	return fmt.Sprintf("%dms", d.Milliseconds())
}

// displayURL drops the bare "/" path ("https://example.com/" prints as
// "https://example.com") but keeps a trailing slash that is part of a path.
func displayURL(raw string) string {
	if u, err := url.Parse(raw); err == nil && u.Path == "/" && u.RawQuery == "" && u.Fragment == "" {
		return strings.TrimSuffix(raw, "/")
	}
	return raw
}

type waterfallLine struct {
	label string
	value string
	color string
}

func printWaterfall(w io.Writer, results []HopResult) {
	for i, r := range results {
		fmt.Fprintln(w, displayURL(r.URL))

		if r.Error != "" {
			fmt.Fprintf(w, " %s── %s%s%s\n", colorRed, "ERROR", reset, " "+r.Error)
			continue
		}

		statusText := ""
		redirectTo := ""
		if r.StatusCode > 0 {
			statusText = fmt.Sprintf("← %d", r.StatusCode)
			if isRedirect(r.StatusCode) && i+1 < len(results) {
				redirectTo = "  → " + results[i+1].URL
			}
			if r.BodySize > 0 {
				if r.BodySize >= 1024 {
					statusText += fmt.Sprintf("  %.1f KB", float64(r.BodySize)/1024)
				} else {
					statusText += fmt.Sprintf("  %d B", r.BodySize)
				}
			}
		}

		lines := []waterfallLine{
			{"DNS", fmt.Sprintf("%s    %s", formatDuration(r.DNS.Duration), r.DNS.Value), colorCyan},
			{"TCP Connect", formatDuration(r.TCPConnect.Duration), colorYellow},
		}
		if r.TLS.Duration > 0 {
			lines = append(lines, waterfallLine{"TLS Handshake", fmt.Sprintf("%s    %s", formatDuration(r.TLS.Duration), r.TLS.Version), colorBlue})
		}
		lines = append(lines, waterfallLine{"HTTP Request", formatDuration(r.HTTP.Duration), colorGreen})
		if statusText != "" {
			lines = append(lines, waterfallLine{statusText, "", colorGreen})
		}

		for j, line := range lines {
			prefix := " ├──"
			if j == len(lines)-1 {
				prefix = " └──"
			}
			fmt.Fprintf(w, " %s%s %s%s%s", prefix, line.color, line.label, reset, line.value)
			if line.color == colorGreen && strings.HasPrefix(line.label, "←") && redirectTo != "" {
				fmt.Fprint(w, redirectTo)
			}
			fmt.Fprintln(w)
		}
		if i < len(results)-1 {
			fmt.Fprintln(w)
		}
	}
}

// headerFlags collects repeated --header values.
type headerFlags []string

func (h *headerFlags) String() string { return strings.Join(*h, ", ") }

func (h *headerFlags) Set(v string) error {
	name, _, ok := strings.Cut(v, ":")
	if !ok || strings.TrimSpace(name) == "" {
		return fmt.Errorf("want \"Name: value\", got %q", v)
	}
	*h = append(*h, v)
	return nil
}

// parseArgs parses flags that appear before or after the URL.
func parseArgs(fs *flag.FlagSet, args []string) ([]string, error) {
	var positional []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		args = fs.Args()
		if len(args) == 0 {
			return positional, nil
		}
		positional = append(positional, args[0])
		args = args[1:]
	}
}

func printVersion(w io.Writer) {
	fmt.Fprintf(w, "==> S-Tech Labs / %s %s <==\n\n", toolName, Version)
	fmt.Fprintf(w, "  Description:  %s\n", description)
	fmt.Fprintf(w, "  Repo:         https://github.com/s-tech-labs/%s\n", toolName)
	fmt.Fprintln(w, "  License:      MIT")
	fmt.Fprintln(w, "  Copyright:    (c) 2026 S-Tech Solutions — https://stech-sol.com")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "  Part of S-Tech Labs — https://labs.stech-sol.com")
}

// helpText is printed by --help after the "httptrace vX.Y.Z — ..." line.
const helpText = `
Usage:
  httptrace [options] <URL>

Options:
  -X, --method <METHOD>     HTTP method (default: GET, or POST with --data)
  -H, --header <HEADER>     Request header "Name: value" (repeatable)
  -d, --data <BODY>         Request body to send (method defaults to POST)
  -k, --insecure            Skip TLS certificate verification
  -t, --timeout <SECONDS>   Max seconds per hop (default: 10)
  -m, --max-hops <N>        Max redirects to follow (default: 5)
  -j, --json                Output as JSON
  -h, --help                Show this help and exit
  -V, --version             Show version and licence and exit

Examples:
  httptrace https://example.com/api
  httptrace --method POST --header 'Authorization: Bearer <token>' --data '{"ping":true}' https://api.example.com
  httptrace --json --max-hops 10 http://example.com
  httptrace -k -t 3 https://localhost:8443/health

Notes:
  A URL without a scheme is fetched over https.
  Authorization, Cookie and Proxy-Authorization headers are dropped when
  a redirect leads to another host.

Exit status:
  0  Trace finished (the final response may have any HTTP status)
  1  The URL is invalid or a hop failed (DNS, connect, TLS or HTTP error)
  2  Usage error (bad option or argument)

Manual: https://labs.stech-sol.com/tools/httptrace
`

func printHelp(w io.Writer) {
	fmt.Fprintf(w, "%s %s — %s\n", toolName, Version, description)
	_, _ = io.WriteString(w, helpText)
}

// usageError reports a mistake on the command line and returns exit status 2.
func usageError(w io.Writer, format string, a ...any) int {
	fmt.Fprintf(w, "%s: %s\n", toolName, fmt.Sprintf(format, a...))
	fmt.Fprintf(w, "Run '%s --help' for usage.\n", toolName)
	return 2
}

// flagMessage restates an error from the flag package with the option
// spelt the way it is documented ("--long" or "-x").
func flagMessage(err error) string {
	msg := err.Error()
	if name, ok := strings.CutPrefix(msg, "flag provided but not defined: -"); ok {
		return "unknown option " + optionName(name)
	}
	if name, ok := strings.CutPrefix(msg, "flag needs an argument: -"); ok {
		return "option " + optionName(name) + " needs a value"
	}
	if arg, ok := strings.CutPrefix(msg, "bad flag syntax: "); ok {
		return "invalid option " + arg
	}
	// The flag package words a rejected value in one of two ways:
	//   invalid value "x" for flag -name: detail
	//   invalid boolean value "x" for -name: detail
	for _, prefix := range []string{"invalid value ", "invalid boolean value "} {
		rest, ok := strings.CutPrefix(msg, prefix)
		if !ok {
			continue
		}
		value, qerr := strconv.QuotedPrefix(rest)
		if qerr != nil {
			break
		}
		rest, ok = strings.CutPrefix(rest[len(value):], " for ")
		if !ok {
			break
		}
		rest = strings.TrimPrefix(strings.TrimPrefix(rest, "flag "), "-")
		name, detail, ok := strings.Cut(rest, ": ")
		if !ok {
			break
		}
		msg = "invalid value " + value + " for " + optionName(name)
		if detail != "parse error" {
			msg += ": " + detail
		}
		return msg
	}
	return msg
}

func optionName(name string) string {
	if len(name) == 1 {
		return "-" + name
	}
	return "--" + name
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// run executes the command line and returns the process exit code.
func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet(toolName, flag.ContinueOnError)
	// run prints help and errors itself, in the house format.
	fs.SetOutput(io.Discard)
	var versionFlag bool
	fs.BoolVar(&versionFlag, "version", false, "Print version info and exit")
	fs.BoolVar(&versionFlag, "V", false, "Print version info and exit (shorthand)")
	var method string
	fs.StringVar(&method, "method", "GET", "HTTP method (GET|HEAD|POST|...)")
	fs.StringVar(&method, "X", "GET", "HTTP method (shorthand)")
	var headers headerFlags
	fs.Var(&headers, "header", "HTTP header \"Name: value\" (repeatable)")
	fs.Var(&headers, "H", "HTTP header (shorthand, repeatable)")
	var data string
	fs.StringVar(&data, "data", "", "Request body to send (method defaults to POST)")
	fs.StringVar(&data, "d", "", "Request body to send (shorthand)")
	var insecure bool
	fs.BoolVar(&insecure, "insecure", false, "Skip TLS certificate verification")
	fs.BoolVar(&insecure, "k", false, "Skip TLS certificate verification (shorthand)")
	var timeoutSec int
	fs.IntVar(&timeoutSec, "timeout", 10, "Timeout in seconds per hop")
	fs.IntVar(&timeoutSec, "t", 10, "Timeout in seconds per hop (shorthand)")
	var maxHops int
	fs.IntVar(&maxHops, "max-hops", 5, "Maximum redirects to follow")
	fs.IntVar(&maxHops, "m", 5, "Maximum redirects to follow (shorthand)")
	var jsonOutput bool
	fs.BoolVar(&jsonOutput, "json", false, "Output as JSON")
	fs.BoolVar(&jsonOutput, "j", false, "Output as JSON (shorthand)")

	positional, err := parseArgs(fs, args)
	if errors.Is(err, flag.ErrHelp) {
		printHelp(stdout)
		return 0
	}
	if err != nil {
		return usageError(stderr, "%s", flagMessage(err))
	}

	if versionFlag {
		printVersion(stdout)
		return 0
	}

	switch {
	case len(positional) == 0:
		return usageError(stderr, "missing URL")
	case len(positional) > 1:
		return usageError(stderr, "unexpected argument %q", positional[1])
	case timeoutSec <= 0:
		return usageError(stderr, "--timeout must be at least 1 second")
	case maxHops < 0:
		return usageError(stderr, "--max-hops cannot be negative")
	}

	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })

	opts := options{
		method:   strings.ToUpper(strings.TrimSpace(method)),
		header:   http.Header{},
		insecure: insecure,
		timeout:  time.Duration(timeoutSec) * time.Second,
		maxHops:  maxHops,
	}
	if set["data"] || set["d"] {
		opts.body = &data
		if !set["method"] && !set["X"] {
			opts.method = http.MethodPost
		}
	}
	for _, h := range headers {
		name, value, _ := strings.Cut(h, ":")
		name, value = strings.TrimSpace(name), strings.TrimSpace(value)
		if strings.EqualFold(name, "Host") {
			opts.host = value
			continue
		}
		opts.header.Add(name, value)
	}

	targetURL := positional[0]
	if !strings.Contains(targetURL, "://") {
		targetURL = "https://" + targetURL
	}

	results, err := traceURL(targetURL, opts)
	if err != nil {
		fmt.Fprintf(stderr, "Error: %v\n", err)
		return 1
	}

	if jsonOutput {
		if err := json.NewEncoder(stdout).Encode(results); err != nil {
			fmt.Fprintf(stderr, "Error: %v\n", err)
			return 1
		}
	} else {
		printWaterfall(stdout, results)
	}

	last := results[len(results)-1]
	if last.Error != "" {
		return 1
	}
	if isRedirect(last.StatusCode) && last.StatusCode != http.StatusNotModified && len(results) > maxHops {
		fmt.Fprintf(stderr, "httptrace: stopped after %d redirect(s); raise --max-hops to follow more\n", maxHops)
	}
	return 0
}
