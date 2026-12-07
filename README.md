# zigproxy

Per-application transparent proxying, written in Zig. Chosen programs'
traffic goes through a proxy, goes direct, or is blocked, without the
programs knowing: TCP through SOCKS5 or HTTP proxies or chains of them,
UDP through a single SOCKS5 proxy.

The design follows what [ProxyBridge](https://github.com/InterceptSuite/ProxyBridge)
(MIT) does, rebuilt from scratch rather than translated: one portable
relay and rule engine, and a small redirect per platform. See
[docs/architecture.md](docs/architecture.md) for how and why.

## Platforms

| | Linux | Windows | macOS |
|---|---|---|---|
| Redirect | cgroup v2 eBPF | WinDivert, loaded from the program's own directory | pf anchor `com.apple/zigproxy` (`route-to`, then `rdr`) |
| Status | tested in CI and by hand | x64 tested in CI; ARM64 compiles only | **compiles only; never run on a Mac** |
| Runs as | root | administrator | root |
| `--scope` | a cgroup v2 directory (default: the whole hierarchy) | a process name or path pattern, as in rules (default: every process) | a user name or number (default: every user but the relay's own) |
| TCP | IPv4 and IPv6 | IPv4 and IPv6; IPv6 refused if the relay cannot listen on it | IPv4 and IPv6; IPv6 refused if the relay cannot listen on it |
| UDP | IPv4; native IPv6 UDP is refused for intercepted programs (most fall back to IPv4) | IPv4 and IPv6; datagrams large enough to fragment are dropped | not intercepted |
| Loopback destinations | with `"localhost": true` in a rule | with `"localhost": true` in a rule | never, nor the host's own addresses |
| Host-name rules | from DNS seen on the host | from DNS seen on the host | not available (no DNS sniffer yet) |
| Who sent a UDP datagram | the socket, exactly | the process, from the UDP table, remembered 10 s per endpoint | n/a |
| Reload | `SIGHUP` | not available | `SIGHUP` |
| Changes to the system | none that outlive the process | an inbound firewall rule for the relay port while running | rules in the anchor, and a claim file in /var/run |
| After a forced kill | interception ends with the process | interception ends with the process; the firewall rule is swept at the next start | the rules keep redirecting until the next start clears them |

Nothing intercepted is let around a rule that asked for a proxy, unless
`"udp_fallback": "direct"` asks for UDP to go direct where the proxy cannot
carry it. If interception fails while running, the program stops rather
than look as if it were still routing traffic.

## Usage

```sh
zigproxy check config.json       # validate and summarize
zigproxy run config.json         # intercept until Ctrl+C or SIGTERM
zigproxy run config.json --scope /sys/fs/cgroup/browsers           # Linux
zigproxy run config.json --scope "C:\Program Files\Mozilla Firefox\*"  # Windows
zigproxy run config.json --scope alice                             # macOS
zigproxy version
```

A reload keeps running connections on the rules they started with; an
invalid file leaves the running configuration in place.

On Windows, put `WinDivert.dll` and `WinDivert64.sys` from
[WinDivert 2.2.2](https://github.com/basil00/WinDivert/releases) next to
`zigproxy.exe`.

On macOS, pf's main ruleset must evaluate the `com.apple/*` anchors, as the
system's own /etc/pf.conf does; a run refuses to start otherwise.

## Configuration

```json
{
  "proxies": [
    { "id": 1, "name": "socks", "type": "socks5", "host": "127.0.0.1", "port": 1080 },
    { "id": 2, "name": "office", "type": "http", "host": "proxy.lan", "port": 3128,
      "username": "me", "password": "secret", "send_domain": false },
    { "id": 3, "name": "both", "type": "chain", "hops": [2, 1] }
  ],
  "default_proxy": 1,
  "rules": [
    { "processes": ["telemetry*"], "action": "block" },
    { "processes": ["curl"], "hosts": ["*.example.com", "10.0.0.0/8"], "ports": ["443", "8000-8999"], "protocol": "tcp",
      "action": "proxy", "proxy": 3 },
    { "processes": ["/opt/*/firefox"], "protocol": "tcp", "action": "proxy" },
    { "processes": ["dig"], "protocol": "udp", "localhost": true, "action": "direct" }
  ],
  "udp_fallback": "block",
  "relay": { "tcp_port": 24010, "udp_max_sessions": 256 }
}
```

**Proxies.** `socks5` and `http` (CONNECT) take an optional `username` and
`password`. A `chain` lists 2 to 6 proxy ids, first hop first. With
`send_domain` (the default), a proxy is given the host name the
application looked up for a TCP connection, while that answer's TTL lasts,
instead of the address; UDP is always sent to the address.

**Rules** are checked in order and the first match wins; traffic no rule
matches goes direct. Every field but `action` is optional, and a field
left out matches everything.

- `processes`: glob patterns (`*`, `?`). A pattern with a path separator
  matches the executable's full path, any other its file name.
  Case-insensitive on Windows and macOS.
- `hosts`: addresses, ranges (`10.0.0.0/8`, `10.0.0.1-10.0.0.9`), or names
  with wildcards (`*.example.com`).
- `ports`: ports or ranges (`8000-8999`).
- `protocol`: `tcp`, `udp` or `both` (the default).
- `action`: `proxy` (the rule's `proxy`, else the default proxy), `direct`
  or `block`.
- `localhost`: the rule also applies to loopback destinations, which no
  rule touches otherwise.
- `enabled`: `false` turns the rule off.

**UDP through proxies.** Only a single SOCKS5 proxy can carry UDP. When a
rule sends UDP to an HTTP proxy or a chain, `udp_fallback` decides: `block`
(the default; a warning at load and per flow says how to change it) or
`direct`.

**Relay.** `tcp_port` is where the TCP relay listens; the UDP relay takes
whatever free port the system gives it, so it needs none configured.
`handshake_timeout_ms` (10000) bounds reaching a destination or proxy;
`tcp_idle_timeout_s` (300) and `udp_idle_timeout_s` (60) end silent
connections and flows; beyond `udp_max_sessions` (256) new UDP flows are
dropped until some close.

`"enabled": false` at the top level sends everything direct.

## Host names

Name rules and `send_domain` rely on seeing the DNS answer the application
got. An answer counts only if it matches a query seen leaving the host
(same id, question, server and port), so a datagram from port 53 that
answers nothing asked teaches nothing. That pairing is not authentication:
whoever can see the query (the resolver, or anyone on the path) can still
answer it. Encrypted DNS (DoH, DoT) is not seen: those names stay
unknown and only address rules apply. A program that must not escape a name
rule should also have a rule for everything else, such as `block`. An
address that answers for two names at once (a CDN) has no name until all
but one have expired.

## Build and test

Requires Zig 0.17.1.

```sh
zig build -Doptimize=ReleaseSafe             # zig-out/bin/zigproxy
zig build test                               # every suite
zig build test-dns                           # one suite
ci/run-suites.sh test                        # every suite in isolation, with a summary
zig build check -Dtarget=aarch64-macos       # compile-only check
zig build -Dtarget=x86_64-windows -Dwindivert=<dir with WinDivert.dll>
```

The end-to-end suite intercepts for real and needs root or administrator;
it skips without, unless built with `-De2e-required`.

## Performance

`zig build bench` measures throughput, latency and zigproxy's own CPU and
memory. Each test runs in four setups: the client talking to the server
directly, the client using a SOCKS5 proxy itself, and the client
intercepted by zigproxy under a `direct` rule and under a `proxy` rule
that goes to the same SOCKS5 proxy. The servers and the proxy run inside
the benchmark, on loopback, so the numbers show the cost of the relay and
the redirect, not of a network. Each figure is the median of three runs.

```sh
sudo zig build bench -Doptimize=ReleaseSafe                       # Linux, as root
zig build bench -Doptimize=ReleaseSafe -Dwindivert=<dir>          # Windows, as administrator
zig build bench -Doptimize=ReleaseSafe -Dbench-quick -Dbench-reps=1   # a smaller, faster run
```

The **Benchmark** workflow runs it on GitHub's runners (4 vCPUs, shared
virtual machines) for every push to a `perf/` branch and on demand; the
report is in the job summary. Numbers move by 20% or more between runs
there, so compare columns within one run. These are from one run of
commit 69550c0.

**Linux** (AMD EPYC 7763, kernel 7.0):

| | direct | SOCKS5 in app | zigproxy direct | zigproxy SOCKS5 |
|---|---:|---:|---:|---:|
| TCP upload, 1 connection (MiB/s) | 4404 | 1910 | 1675 | 1574 |
| TCP download, 1 connection (MiB/s) | 2836 | 1700 | 1881 | 1575 |
| TCP upload, 8 connections (MiB/s) | 8841 | 4231 | 3235 | 2560 |
| New connections per second | 8658 | 3444 | 2914 | 1830 |
| Connect + first byte, p50 / p99 (µs) | 79 / 117 | 253 / 306 | 293 / 350 | 489 / 562 |
| Round trip on an open connection, p50 (µs) | 30 | 68 | 66 | 112 |
| UDP round trip, p50 (µs) | 33 | | 84 | 122 |
| UDP flood: delivered (MiB/s), lost | 209, 0% | | 75, 38% | 55, 60% |

zigproxy itself used 0.5 to 0.8 s of CPU per GiB relayed and about 0.35 s
per 1000 connections. It held 1000 open connections at once, at about
870 KiB of memory and 3 threads each, and used 4 MiB when idle.

**Windows** (Windows Server 2025, AMD EPYC 9V45):

| | direct | SOCKS5 in app | zigproxy direct | zigproxy SOCKS5 |
|---|---:|---:|---:|---:|
| TCP upload, 1 connection (MiB/s) | 4368 | 2117 | 37 | 42 |
| TCP download, 1 connection (MiB/s) | 5934 | 2173 | 437 | 329 |
| TCP upload, 8 connections (MiB/s) | 11879 | 5341 | 359 | 262 |
| New connections per second | 8340 | 3671 | 96 | 122 |
| Connect + first byte, p50 / p99 (µs) | 99 / 133 | 237 / 316 | 10395 / 15011 | 9797 / 15279 |
| Round trip on an open connection, p50 (µs) | 18 | 44 | 149 | 226 |
| UDP round trip, p50 (µs) | 14 | | 94 | 150 |
| UDP flood: delivered (MiB/s), lost | 440, 26% | | 23, 80% | 9, 91% |

zigproxy itself used 2.4 to 3.7 s of CPU per GiB and about 10 s per 1000
connections, about 190 KiB per held connection and 17 MiB when idle.

What this shows:

- On Linux, an intercepted program gets about what it would get by using a
  SOCKS5 proxy itself. The cost is the relay's extra copy through user
  space; the eBPF redirect adds little.
- On Windows, packets of an intercepted connection pass through
  WinDivert one at a time on one thread, which most likely explains why bulk
  transfers run at a tenth to a hundredth of direct. Each new connection takes about
  10 ms, most likely the lookup of which program owns it (not yet
  measured on its own). A program that opens
  many short connections feels this more than one that streams.
- On Windows, zigproxy could hold only 300 to 500 connections at once in
  this test: past that, the relay could not start the threads for a new
  connection (`ConcurrencyUnavailable`) and refused it. One of the three
  connection runs through SOCKS5 also failed partway.
- UDP floods lose many datagrams through the relay on both systems; UDP
  round trips at a normal pace lost none.

## Releases

For each new version, update `build.zig.zon` and add
`.github/release-notes/vX.Y.Z.md`, then merge to `main`. In **Actions →
Release → Run workflow**, select `main` and enter the matching `vX.Y.Z`.
Leave **Publish** off to build five packages and `SHA256SUMS` without
changing tags or releases. Turn it on only to ship a new version. Publishing
requires successful main CI for the exact commit checked out by this run
and refuses to reuse an existing tag. If no CI run started after the merge,
run **CI** on `main` manually before publishing. The Windows package does not
bundle WinDivert.

To build locally, run `ci/package.sh dist` with Zig 0.17.1. The output
directory must be empty. Verify the archives with
`(cd dist && sha256sum -c SHA256SUMS)`.

## License

MIT. WinDivert, which the Windows build loads at run time, is LGPL-3.0 or
GPL-2.0 and is not part of this repository.
