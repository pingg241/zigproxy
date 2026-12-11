//! Runtime: the shared engine state, the relay, and the plumbing between
//! application connections and their destinations.

pub const Engine = @import("Engine.zig");
pub const Relay = @import("Relay.zig");
pub const UdpRelay = @import("UdpRelay.zig").UdpRelay;
/// The largest datagram the UDP relay carries.
pub const max_datagram = @import("UdpRelay.zig").max_datagram;
pub const dial = @import("dial.zig");
pub const stream = @import("stream.zig");
pub const Monitor = @import("Monitor.zig");
pub const timing = @import("timing.zig");

test {
    @import("std").testing.refAllDecls(@This());
}
