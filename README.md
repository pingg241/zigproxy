# zigproxy

Per-application transparent proxying in Zig: route chosen programs' TCP and
UDP traffic through SOCKS5 or HTTP proxies (or chains of them), send it
direct, or block it, without the programs knowing.

Work in progress. Design inspired by
[ProxyBridge](https://github.com/InterceptSuite/ProxyBridge) (MIT), rebuilt
from scratch around Zig's strengths.

## Build and test

Requires Zig 0.17.1.

```sh
zig build test            # every suite
zig build test-dns        # one suite
ci/run-suites.sh test     # every suite in isolation, with a summary
zig build check -Dtarget=aarch64-macos   # compile-only check
```
