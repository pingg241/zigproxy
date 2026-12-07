//! Platform-independent core: rules, configuration, DNS learning and IP packets.

pub const glob = @import("glob.zig");
pub const pattern = @import("pattern.zig");
pub const rule = @import("rule.zig");
pub const dns = @import("dns.zig");
pub const Config = @import("Config.zig");
pub const ip = @import("ip.zig");

test {
    @import("std").testing.refAllDecls(@This());
}
