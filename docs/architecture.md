# Architecture

zigproxy is a redesign in idiomatic Zig, not a port. ProxyBridge (MIT,
reference snapshot 9525a73) shows *what* the tool must do; how it is done
here is chosen afresh. This file records decisions once they are settled;
open questions live in the pull request until then.

## One decision point

Every platform does the same small job: steer an application's connection
to the local relay and remember where it was going. Everything else (which
rule matches, which proxy, the handshakes, the byte pump) happens once, in
portable userspace code shared by all platforms.

```
 app ──connect()──▶ [platform redirect] ──▶ relay (127.0.0.1:24010)
                          │ origin: dst, port, pid, exe
                          ▼
                   Engine: rules ─▶ direct / block / proxy chain
                          │
                          ▼
                   dial ─▶ SOCKS5 / HTTP CONNECT hops ─▶ destination
```

| Platform | Redirect | Origin lookup |
|---|---|---|
| Linux | cgroup `connect4/6` eBPF rewrites the destination to the relay; programs are assembled in Zig at compile time (no clang, libbpf or BTF) | eBPF map keyed by the app socket's local address and port, which is exactly the relay's peer; pid from the program, exe from `/proc` |
| Windows | WinDivert packet reflection; the DLL is loaded at run time from the program's own directory only | NAT table keyed by a relay-side port allocated per connection, unique by construction; pid from the TCP table |
| macOS (compile-checked only) | pf: `route-to` lo0, then `rdr` to the relay, in an anchor of its own | `DIOCNATLOOK`; pid by walking sockets with libproc |

## Modules

`core` ← `proto` ← `engine` ← `platform` ← `app`. Each layer only imports
the ones to its left.

- **core**: addresses as one `u128` (IPv4 mapped), host and port patterns,
  rules, validated configuration, DNS answer parsing and the name cache.
  Pure, allocation-free at decision time.
- **proto**: SOCKS5 and HTTP CONNECT handshakes over any `std.Io.Reader` and
  `Writer`, so they are tested against fixed buffers. A plain proxy is a
  chain of one hop. Each SOCKS5 phase (greeting, auth, request) waits for
  its reply, as RFC 1928 requires; tests run against a scripted peer that
  refuses bytes sent out of turn.
- **engine**: the relay, dialing, the pump, and configuration reload. The
  configuration is an immutable snapshot swapped under a reference count, so
  a reload never pauses traffic and in-flight connections keep their rules.
- **core** also holds the IPv4/IPv6 packet view (`ip`) that packet-level
  platforms share: endpoints, in-place rewriting, checksums.
- **platform**: the per-OS redirect and origin lookup behind one small
  interface (`Relay.Origins`), plus each interceptor's ongoing work
  (`run`: learning host names; on Windows, also moving packets).

## Windows NAT entries

Reflection works like a real NAT rather than reusing the app's source port.
When an app's SYN is intercepted, the connection (its full 4-tuple) is
given a relay-side port from a pool, and the packet reaches the relay from
that port. The relay's peer port then identifies exactly one connection, so
two apps that share a source port (different local addresses, IPv4 and
IPv6) cannot be confused. A second table maps the app's 4-tuple to its
port for the packets that follow.

An entry lives until both sides have closed (or either reset), plus a
TIME_WAIT hold so late packets still translate, and is then returned to
the pool. Free ports are reused in the order they were freed, so a port
comes back as late as possible. If the pool is exhausted, entries silent
for an hour are presumed lost and reclaimed; failing that the app's
connection is reset and the reason logged. It is never passed through
untranslated, which would bypass the rules.

The decisions (`Reflector`) are separate from WinDivert, so they are
tested on any system; the interceptor only moves packets. The relay
listens on every address, because a reflected connection arrives at the
address the application used, and the packet filter drops anything for
the relay port that this program did not inject. Windows Firewall would
still drop those arrivals on any interface but loopback whenever it cannot
ask the user (a service, or a Public network such as a VPN adapter). So
while interception runs, a rule allows TCP to the relay port for this
executable only. It is added only once packets are moving through the
filter, and removed before they stop, so it opens nothing the filter does
not close; the relay also turns away any peer it has no record of. Neither
step holds up traffic: PowerShell takes seconds, and every packet the
filter takes waits while no one moves it. A run that is killed cannot
remove its rule, so every start sweeps the leftovers, before the filter. The rules are managed with PowerShell's
NetSecurity cmdlets rather than `netsh`: their output reads the same in
every language, and a rule has an id that Windows keeps unique (`netsh`
names are display names, which any number of rules may share, and a
`netsh` delete removes every rule that matches). Each rule sits in the
group `zigproxy`, with the id `zigproxy-relay-<pid>-<port>-<nonce>`. A
leftover is a rule in that group whose process no longer listens on its
port; it is removed by id, and only if it is in every other way exactly
what this program makes (inbound, allow, every profile and address, TCP,
that port, this executable). Anything else, including a rule of the
user's that copies ours but for one detail, stays, and is logged with the
command that removes it. A live rule of this same executable for another
process means two runs at once, which relay each other's connections, so
that is a warning too. If the rule cannot be added, interception goes on and a
warning says why remote connections may time out.

Each new connection's owner is looked up once, at its SYN. This program's
own connections, the kernel's, and (with a process scope) those of
processes outside it or whose executable cannot be read are passed
through. A connection whose owner cannot be found at all is reset and
logged: passing it would bypass the rules, and reflecting it could loop
the relay into itself. If WinDivert fails while running, the program
stops with an error rather than carry on without interception.

## macOS

pf's rules go in the anchor `com.apple/zigproxy`, which the system's own
ruleset evaluates, so the user's ruleset is never edited. Outgoing TCP is
sent round through lo0 (`route-to`), where `rdr` points it at the relay;
the relay asks pf where it was going (`DIOCNATLOOK`) and walks processes'
sockets (libproc) for the one with that pair of ends. pf is enabled by
reference (`pfctl -E`) and released with its token, so a pf the user had
on stays on, and one they had off goes off again.

The anchor counts only if the main ruleset evaluates `com.apple/*` for
both redirection and filtering, as macOS's own /etc/pf.conf does; without
both, a run refuses to start rather than claim to intercept, and says what
an administrator has to add (it never reloads the ruleset itself). pf's
rules outlive the process, unlike eBPF links or a WinDivert handle, so one
run at a time holds a claim: an exclusive lock on /var/run/zigproxy.pf,
which also keeps the pf tokens still owed, its own among them. A second
run is refused. A run that was killed loses the lock with its process but
leaves its token there; so does a run whose `pfctl -X` failed. The next
run clears the anchor (and refuses to start if it cannot) and releases
what is owed before it loads its own rules; a token that still will not
release, and that pf still lists among its references, stays owed for the
run after. Nothing owed is forgotten: a run
refuses to start when the file cannot be read or holds anything but
tokens, or when, after releasing, no room is left to note its own (eight
at most), and says which tokens to release by hand. Until then, the dead
run's rules still redirect. /var/run is emptied when the system starts,
as pf forgets its tokens.

pf tells sockets apart by user, not process, which sets the limits:

- The relay's own connections are told apart by its user, so that user's
  connections are never intercepted (run as root: root's are not). The
  scope is a user name or number, and cannot be the relay's own user.
- Connections to the host itself (loopback, or any of its own addresses)
  are not intercepted: they reach lo0 without route-to, and `rdr` cannot
  tell the relay's connection to a local proxy from an application's, so
  it would loop. Only what route-to sent to lo0 is redirected.
- UDP is not intercepted, and host names are not learned (no DNS
  sniffer yet), so name rules do not match there.

Without an IPv6 relay, IPv6 TCP is refused rather than let around it.

## Host names

Names come from DNS answers observed on their way to applications, and
the address the application connected to always stays the fact.

An answer seen on the wire is believed only if it answers a query seen
leaving: same id and question, from the server asked, to the port that
asked, once, within ten seconds. Anyone can send a datagram from port 53;
only someone who saw the query can answer it, as the resolver itself
requires. Answers a SOCKS5 proxy carries back are learned in the relay,
which already takes them only from the destination asked. Within an
answer, only address records of class IN count, for the name asked or an
alias its CNAMEs lead to (eight names at most), and each lasts no longer
than the CNAMEs on the way to it.

- Within the answer's TTL the name is *fresh*: rules can match it, and a
  proxy with `send_domain` is given the name instead of the address.
- For at least 60 seconds after the answer it is kept as a *hint* only:
  rules can still match it, because applications cache answers longer than
  their TTL (Chromium keeps system lookups a minute, Java 30 seconds), but
  the proxy is given the address.
- An address that answers for two different names while both are kept (a
  CDN, shared hosting) has no name until all but one have expired.

With no name (never observed, expired, ambiguous, or resolved over an
encrypted channel), name rules do not match and address rules still do. A
process whose traffic must not escape a name rule should therefore also
have an explicit rule for everything else, such as `block` or a proxy.

## UDP

Only a single SOCKS5 proxy can carry UDP. When a rule sends UDP to a proxy
that cannot (HTTP, or a chain), `udp_fallback` decides: `block` (the
default: a rule asked for a proxy, so nothing goes around it unasked) or
`direct` (ProxyBridge's behavior). Either way the fallback is logged with
the rule that caused it. Explicit direct and block rules, and proxies that
can carry UDP, are never a fallback.

A flow (an application endpoint and a destination) is decided on its first
datagram. An endpoint has a holder too, as far as the platform can tell:
on Linux the socket, on Windows the process. When the holder changes (a
port closed and bound again), the new one is decided afresh and the old
one's flows end, so it neither inherits a verdict nor gets answers meant
for the old. Windows learns of the change only when its record of the
port's owner expires, up to ten seconds later, and a socket shared by two
processes there counts as changing hands whenever the sender changes. A blocked flow costs only a slot in a small table, so a busy one
is logged once per idle period, not once per datagram. Any other flow gets
a session, up to `relay.udp_max_sessions` (256); beyond that new flows are
dropped, never sent some other way. Handing a datagram to the relay only
queues it (a bounded queue per session), so neither the platform nor
another flow ever waits on a slow upstream. As with a NAT, only the
destination can answer a flow: a datagram from any other address, or that
a proxy says came from one, is dropped, so an application never takes a
stranger's datagram for its destination's. A session ends when the flow
has been quiet for `udp_idle_timeout_s`, or when its SOCKS5 proxy closes
the association's control connection (RFC 1928 §6); the next datagram
starts afresh under the same rules.

On Windows the divert handle also takes outbound UDP. A datagram from an
intercepted program is handed to the relay and the original dropped; the
reply is built as if the destination had sent it and injected inbound on
the interface the datagram left by (outbound on loopback, as Windows
delivers it). The sender is found in the UDP table and remembered for ten
seconds per endpoint, so a busy flow does not ask the system each time; a
sender that cannot be found is dropped, not let through. DHCP, multicast
and broadcast are never taken. Two limits: a datagram large enough to be
fragmented is dropped (its later fragments cannot be told apart from
anyone else's), and on loopback, answers to the relay's own sockets are
recognized by port and passed.

On Linux the kernel cannot hand a datagram to userspace and drop it, so
the flow is sent there instead. Each flow (a process and a destination)
gets a loopback address of its own, 127.x.y.z, picked by a hash of the
flow with a few next places tried, and filed in an LRU map. `connect` and
`sendmsg` send the flow to that address at the interceptor's UDP socket,
which learns the address from IP_PKTINFO and so the flow, and answers from
the same address; `recvmsg` and `getpeername` show the application the
real destination. DHCP, multicast, broadcast and the relay's own sockets
are left alone. Intercepted programs cannot send to the interceptor's UDP
port themselves (refused): the socket learns the flow only from the
address a datagram came to, so that would let one program send as
another's flow. Processes outside the scope are not held to rules at all,
so this is not isolation from them. One gap: native IPv6 UDP cannot be sent to an IPv4
address and IPv6 loopback has only one, so it is refused (EPERM) for
intercepted programs, except multicast and, while loopback is not
intercepted, `::1`. Applications that try IPv6 first then use IPv4; one
that only speaks IPv6 cannot send UDP. Nothing goes around a proxy unasked.
macOS does not intercept UDP (see macOS).

## Timeouts

No socket operation is given a timeout of its own (not every `std.Io`
implements one; Windows does not). A dial races one timer and the loser is
canceled; the pump watches for silence and cancels both copies. If the
race cannot be started (no concurrency available), the connection is
refused rather than dialed without a deadline.

## Tests

Every suite is its own test binary and its own build step (`test-<name>`),
so one failure never hides another; `ci/run-suites.sh` runs them in
isolation and each test is bounded by a timeout. The relay suite runs real
sockets end to end against mock SOCKS5 and HTTP proxies. `e2e` adds real
interception: a helper process, the only one in scope, connects to mock
servers by their own addresses, to an address nothing answers at (reached
only through a proxy), and twice from the same local port to different
servers. It runs on Linux, and on Windows given WinDivert
(`-Dwindivert=<dir>`; CI fetches a pinned release). It needs root or
administrator and skips without, unless built with `-De2e-required`, as
CI does, so missing privileges fail the run.
