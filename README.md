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
| Reload | `SIGHUP`, or the control interface | the control interface | `SIGHUP`, or the control interface |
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
zigproxy run config.json --control 7070  # also serve the control interface
zigproxy version
```

A reload keeps running connections on the rules they started with; an
invalid file leaves the running configuration in place.

### Desktop app (Windows)

Download the `x86_64-windows.zip` release for Windows x64. Extract it,
then place the x64 `WinDivert.dll` and `WinDivert64.sys` from the linked
upstream WinDivert release beside the two executables before starting the
proxy core. The desktop window can open and edit settings without the driver.

`zigproxy-app.exe`, next to `zigproxy.exe` and WinDivert, is a window for
the same work without a terminal or JSON: choose programs (or click "加规则"
on a live connection), write rules, add proxies, then start and stop. It
runs as you; each start asks Windows once for administrator rights to run
`zigproxy.exe`, and from then on the app talks to it only through the
control interface below. Closing the window while zigproxy runs asks
whether to leave it running in the background; opening the app again finds
it.

| File | Holds |
|---|---|
| `%APPDATA%\zigproxy\config.json` | the configuration the app edits; checked with zigproxy's own parser before every save |
| `%APPDATA%\zigproxy\desktop.txt` | the app's look: `system`, `light` or `dark` |
| `%LOCALAPPDATA%\zigproxy\control-token`, `control-port` | how the app reaches the running zigproxy |
| `%LOCALAPPDATA%\zigproxy\zigproxy.log` | zigproxy's log from the last start the app made |

### Desktop app (Linux)

Download `x86_64-linux-desktop.tar.gz` for x64 glibc Linux. The CI release
runs on Ubuntu 24.04 with X11 or XWayland, cairo and pango. On Ubuntu,
the runtime libraries are `libx11-6 libcairo2 libpango-1.0-0
libpangocairo-1.0-0`. Run `./zigproxy-app` from the extracted bundle,
keeping the core beside it. The other Linux archives remain portable
CLI-only builds. There is no macOS desktop app in this release.

`zigproxy-app`, next to `zigproxy`, is the same window on Linux: an X11
window (XWayland on Wayland desktops) drawn with cairo and pango. Each start
asks for administrator rights through `pkexec`, so the desktop's polkit
agent shows its password prompt; the app itself runs as you. Choosing a
program and the question when closing while zigproxy runs use `zenity` or
`kdialog` when one is installed. Building it needs the X11, cairo and
pango development packages (on Debian and Ubuntu: `libx11-dev
libcairo2-dev libpango1.0-dev libfontconfig-dev`); `-Ddesktop=false` leaves it out.
`share/applications/zigproxy.desktop` puts it in the desktop's app list
when the install prefix is on `PATH`.

| File | Holds |
|---|---|
| `~/.config/zigproxy/config.json`, `desktop.txt` | as on Windows |
| `~/.local/state/zigproxy/control-token`, `control-port`, `zigproxy.log` | as on Windows; the directory is readable by you alone |

The app's pages, drawing and behaviour are platform-neutral and tested
without a window (`zig build test-desktop-flow`): adding a proxy and a
rule, starting, a reload changing zigproxy's state, and stopping, against
the real control interface in-process with nothing intercepted.

The window carries its own Latin typefaces so it looks the same on every
machine: IBM Plex Sans and Mono for the light look, Geist and Geist Mono
for the dark one, cut down to the characters the app uses and renamed
"Zigproxy …" as their licence asks. Chinese text uses the system's
fonts. Both are under the SIL Open Font License, included as
`OFL-IBM-Plex.txt` and `OFL-Geist.txt`; `ci/make-fonts.py` rebuilds them.

### Control interface

`--control <port>` serves a small HTTP interface on `127.0.0.1` only. The
desktop app uses it to show live connections with the rule and proxy each
one took, the hit count of every rule, and to save the configuration,
reload and stop; the app itself runs without privileges. Every call needs
the access token in an `Authorization: Bearer` header: `--control-token
<file>` reads it from a file (32 hexadecimal digits), otherwise a random one
is printed at start. Calls whose `Host` or `Origin` is not the interface's
own address are refused, so web pages cannot drive it.

| Call | Does |
|---|---|
| `GET /api/state` | connections, totals, rule hits, reload status |
| `GET /api/config` | the configuration file's text and its generation |
| `POST /api/check` | validates a configuration without applying it |
| `PUT /api/config` | validates, writes the file, reloads |
| `POST /api/reload`, `POST /api/stop` | as `SIGHUP` and `SIGTERM` |
| `GET /api/timing`, `POST /api/timing/reset` | how long each stage of setting up a connection took, and how many connections the relay carries (for diagnosing; see `src/engine/timing.zig`) |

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
zig build -Dtarget=x86_64-windows -Dwindivert=<dir with WinDivert.dll>  # also zigproxy-app.exe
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
the redirect, not of a network. The setups take turns, one round each per
repetition, after one smaller uncounted run of each test. Each figure is
the median of the rounds that succeeded, out of three; rounds that failed
are counted apart, so a figure says how fast things went when they
worked, not how often they did. The report lists every round, and the
client says where and why a connection failed.

```sh
sudo zig build bench -Doptimize=ReleaseSafe                       # Linux, as root
zig build bench -Doptimize=ReleaseSafe -Dwindivert=<dir>          # Windows, as administrator
zig build bench -Doptimize=ReleaseSafe -Dbench-quick -Dbench-reps=1   # a smaller, faster run
```

The **Benchmark** workflow runs it on GitHub's runners (4 vCPUs, shared
virtual machines) for every push to a `perf/` branch and on demand; the
report is in the job summary. It is not a gate for merging: the same
commit can measure quite differently from one runner to the next (on
Windows, 37 to 107 MiB/s for one upload through zigproxy), so compare
columns within one run, and compare two commits by running both on the
same machine. These are from one run of commit d50b6ca.

**Linux** (Intel Xeon 6975P-C, kernel 7.0):

| | direct | SOCKS5 in app | zigproxy direct | zigproxy SOCKS5 |
|---|---:|---:|---:|---:|
| TCP upload, 1 connection (MiB/s) | 6366 | 3418 | 2919 | 2608 |
| TCP download, 1 connection (MiB/s) | 6374 | 3908 | 3492 | 2915 |
| TCP upload, 8 connections (MiB/s) | 14747 | 7059 | 6471 | 4344 |
| New connections per second | 19321 | 6516 | 6111 | 3754 |
| Connect + first byte, p50 / p99 (µs) | 41 / 64 | 132 / 186 | 148 / 201 | 251 / 320 |
| Round trip on an open connection, p50 (µs) | 10 | 14 | 15 | 72 |
| UDP round trip, p50 (µs) | 8 | | 66 | 78 |
| UDP flood: delivered (MiB/s), lost | 600, 0% | | 270, 43% | 163, 68% |

No run failed. zigproxy itself used 0.3 to 0.35 s of CPU per GiB relayed
and about 0.18 s per 1000 connections. It held 1000 open connections at
once, at about 860 KiB of memory and 3 threads each, and used 5 MiB when
idle.

**Windows** (Windows Server 2025, Intel Xeon Platinum 8573C):

| | direct | SOCKS5 in app | zigproxy direct | zigproxy SOCKS5 |
|---|---:|---:|---:|---:|
| TCP upload, 1 connection (MiB/s) | 4611 | 1511 | 181 | 146 |
| TCP download, 1 connection (MiB/s) | 3807 | 1387 | 275 | 192 |
| TCP upload, 8 connections (MiB/s) | 7536 | 2664 | 238 | 176 |
| New connections per second | 4352 | 1935 | 724 | 440 |
| Connect + first byte, p50 / p99 (µs) | 181 / 295 | 455 / 775 | 1280 / 1915 | 2176 / 2676 |
| Round trip on an open connection, p50 (µs) | 38 | 87 | 284 | 423 |
| UDP round trip, p50 (µs) | 27 | | 174 | 290 |
| UDP flood: delivered (MiB/s), lost | 357, 6% | | 13, 83% | 7, 91% |

No run failed. zigproxy itself used 4.3 to 6.3 s of CPU per GiB and 1.6
to 2.4 s per 1000 connections. It held 1000 open connections at once
with none dropped, at about 190 KiB each, and used 18 MiB when idle.

What this shows:

- On Linux, an intercepted program gets about what it would get by using a
  SOCKS5 proxy itself. The cost is the relay's extra copy through user
  space; the eBPF redirect adds little.
- On Windows, a new connection through zigproxy takes about 1.3 ms
  (`direct`) to 2.2 ms (SOCKS5). An earlier run, on a different runner
  (AMD EPYC), measured about 20 ms; zigproxy's own timing then showed it
  spent most of that reading the system's TCP table twice to learn which
  program opened the connection, and zigproxy now learns that from
  WinDivert's connect() reports instead. The two runs are separate
  observations on different machines, not a measured speed-up. The same
  timing, at `GET /api/timing` on the control interface, shows what is
  left: about 45 µs per connection to read the program's path, and the
  time to connect onward.
- On Windows, bulk transfers through zigproxy still get only 3% to 7% of
  direct under the `direct` rule and 2% to 5% through SOCKS5, depending
  on the test. Every packet goes through WinDivert to user space and
  back; that path is the next thing to measure.
- On Windows, zigproxy now starts each thread with 256 KiB of committed
  stack instead of 16 MiB, so it is no longer limited to about 500 held
  connections. It also keeps clear, for two minutes after it starts, the
  relay-side ports that an earlier run left in TIME_WAIT, so the first
  connections after a quick restart no longer time out.
- UDP floods lose many datagrams through the relay on both systems; UDP
  round trips at a normal pace lost none.

## Releases

For each new version, update `build.zig.zon` and add
`.github/release-notes/vX.Y.Z.md`, then merge to `main`. Successful push CI on the exact new-version commit
starts release packaging automatically. For a manual build or retry, in **Actions →
Release → Run workflow**, select `main` and enter the matching `vX.Y.Z`.
Leave **Publish** off to build six packages and `SHA256SUMS` without
changing tags or releases. Turn it on only to ship a new version. Publishing
requires successful main CI for the exact commit checked out by this run
and refuses to reuse an existing tag. If no CI run started after the merge,
run **CI** on `main` manually before publishing. The Windows package does not
bundle WinDivert.

To build locally on x64 Linux, install the desktop development libraries
listed above and run `ci/package.sh release-dist` with Zig 0.17.1. The
output directory must be empty. Verify the archives with
`(cd release-dist && sha256sum -c --strict SHA256SUMS)`.

## License

MIT. WinDivert, which the Windows build loads at run time, is LGPL-3.0 or
GPL-2.0 and is not part of this repository.
