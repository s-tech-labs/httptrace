httptrace 0.2.1
HTTP request path tracer with a waterfall timing diagram. DNS, TCP, TLS,
redirects — all measured.

Traces the full path of an HTTP request and renders a waterfall diagram in
your terminal. Measures DNS resolution, TCP connect time, TLS handshake
duration, and HTTP response time per hop. Follows redirects up to a
configurable depth. Color-coded output makes it easy to spot where latency
lives. Great for debugging slow APIs, CDN issues, and proxy chains.

  Version:   0.2.1
  Language:  Go
  Platform:  Linux x86-64 (static binary)
  Licence:   MIT
  Manual:    https://labs.stech-sol.com/tools/httptrace
  Source:    https://github.com/s-tech-labs/httptrace

FEATURES
  - DNS resolution timing with server IP display
  - TCP connect and TLS handshake duration measurement
  - Redirect following with per-hop waterfall
  - Custom headers, methods, and request body support
  - DNS caching: cached results marked on redirect

INSTALL
  curl -LO https://labs.stech-sol.com/downloads/httptrace/0.2.1/httptrace_linux_amd64
  chmod +x httptrace_linux_amd64
  sudo mv httptrace_linux_amd64 /usr/local/bin/httptrace

  Check the download against the published SHA-256 checksums:
    curl -LO https://labs.stech-sol.com/downloads/httptrace/0.2.1/httptrace_0.2.1_checksums.txt
    sha256sum --check --ignore-missing httptrace_0.2.1_checksums.txt

USAGE
  httptrace v0.2.1 — HTTP request path tracer with a waterfall timing diagram. DNS, TCP, TLS, redirects — all measured.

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

REQUIREMENTS
  - None for the binary. Building needs Go 1.22 or newer; no third-party
    modules.
  - Dependencies: stdlib only — net, crypto/tls, net/http, time

BUILD FROM SOURCE
  git clone https://github.com/s-tech-labs/httptrace.git
  cd httptrace
  CGO_ENABLED=0 go build -trimpath -o httptrace .
  ./httptrace --version

TEST
  go test ./...

LICENCE
  MIT. Copyright (c) 2026 S-Tech Solutions. See LICENSE.

---
Part of S-Tech Labs (https://labs.stech-sol.com), the open source side of
S-Tech Solutions (https://stech-sol.com). For work bigger than a small tool,
Corporate IO (https://corporate-io.com) is S-Tech's custom software house.
