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
| Windows | WinDivert packet reflection, loaded at run time with `std.DynLib` | NAT table keyed by (family, original destination address, app source port), which is the relay's peer after reflection; pid from the TCP table |
| macOS (compile-checked only) | pf `rdr` | `DIOCNATLOOK`, pid via libproc |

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
- **platform**: the per-OS redirect and origin lookup behind one small
  interface (`Relay.Origins`).

## Windows NAT entries

An entry is made when the app's SYN is reflected and lives until both
sides have closed, plus a TIME_WAIT hold so late packets still translate.
If a new SYN arrives for a key that is still live with a different
original destination, the new connection is passed through untouched and
logged, rather than overwriting an entry another connection depends on.

## Host names

Names come from DNS answers observed on their way to applications. An
address keeps its name for the answer's TTL, but at least 60 seconds. An
address that answers for two different names while both are valid (a CDN,
shared hosting) has no name until they expire, so a name rule is never
applied to the wrong site; address rules still apply. A proxy is sent a
name only when there is one.

## UDP

Only a single SOCKS5 proxy can carry UDP. When a rule sends UDP to a proxy
that cannot (HTTP, or a chain), `udp_fallback` decides: `direct` (the
default, as ProxyBridge does) or `block`. Either way the fallback is logged
with the rule that caused it.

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
sockets end to end against mock SOCKS5 and HTTP proxies.
