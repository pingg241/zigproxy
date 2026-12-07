//! A compile-time eBPF assembler and the few bpf(2) calls zigproxy needs.
//!
//! Programs are written as Zig data: instructions, named labels and named
//! slots for what is only known at run time (map fds, the relay port). The
//! assembler resolves jumps and records where each slot goes at compile
//! time, so a misspelt label is a compile error, and loading a program is a
//! copy and a few patches. No clang, libbpf or BTF is involved.

const std = @import("std");
const linux = std.os.linux;
const BPF = linux.BPF;

pub const Insn = BPF.Insn;
pub const Reg = Insn.Reg;

/// Instruction set for programs with jump targets `Label` and run-time
/// values `Slot`.
pub fn Assembler(comptime Label: type, comptime Slot: type) type {
    return struct {
        pub const Op = union(enum) {
            insn: Insn,
            label: Label,
            jump: struct { op: Insn.JmpOp, dst: Reg, src: Operand, to: Label },
            /// `dst = &map` (a two-instruction load of the map's fd).
            map: struct { dst: Reg, slot: Slot },
            /// `dst = value`, zero-extended from 32 bits.
            value: struct { dst: Reg, slot: Slot },

            fn width(op: Op) usize {
                return switch (op) {
                    .label => 0,
                    .map => 2,
                    else => 1,
                };
            }
        };

        pub const Operand = union(enum) { reg: Reg, imm: i32 };

        /// Values for every slot, by name: a missing one is a compile error.
        pub const Values = std.enums.EnumFieldStruct(Slot, i32, null);

        pub fn i(insn: Insn) Op {
            return .{ .insn = insn };
        }
        pub fn label(l: Label) Op {
            return .{ .label = l };
        }
        pub fn jump(op: Insn.JmpOp, dst: Reg, src: anytype, to: Label) Op {
            const operand: Operand = if (@TypeOf(src) == Reg or @typeInfo(@TypeOf(src)) == .enum_literal) .{ .reg = src } else .{ .imm = src };
            return .{ .jump = .{ .op = op, .dst = dst, .src = operand, .to = to } };
        }
        pub fn map(dst: Reg, slot: Slot) Op {
            return .{ .map = .{ .dst = dst, .slot = slot } };
        }
        pub fn value(dst: Reg, slot: Slot) Op {
            return .{ .value = .{ .dst = dst, .slot = slot } };
        }

        const Reloc = struct { at: usize, slot: Slot };

        /// Assembles `ops`. Call at compile time.
        pub fn assemble(comptime ops: []const Op) Program(len(ops), relocCount(ops)) {
            @setEvalBranchQuota(100 * ops.len + 1000);
            var targets: std.enums.EnumArray(Label, ?usize) = .initFill(null);
            var at: usize = 0;
            for (ops) |op| {
                if (op == .label) {
                    if (targets.get(op.label) != null) @compileError("label defined twice: " ++ @tagName(op.label));
                    targets.set(op.label, at);
                }
                at += op.width();
            }

            var p: Program(len(ops), relocCount(ops)) = undefined;
            var r: usize = 0;
            at = 0;
            for (ops) |op| {
                switch (op) {
                    .label => {},
                    .insn => |insn| p.insns[at] = insn,
                    .jump => |j| {
                        const target = targets.get(j.to) orelse @compileError("undefined label: " ++ @tagName(j.to));
                        if (target <= at) @compileError("backward jump to " ++ @tagName(j.to));
                        const off: i16 = @intCast(target - at - 1);
                        p.insns[at] = switch (j.src) {
                            .reg => |src| Insn.jmp(j.op, j.dst, src, off),
                            .imm => |imm| Insn.jmp(j.op, j.dst, imm, off),
                        };
                    },
                    .map => |m| {
                        p.insns[at] = Insn.ld_map_fd1(m.dst, 0);
                        p.insns[at + 1] = Insn.ld_map_fd2(0);
                        p.relocs[r] = .{ .at = at, .slot = m.slot };
                        r += 1;
                    },
                    .value => |v| {
                        p.insns[at] = Insn.alu(32, .mov, v.dst, 0);
                        p.relocs[r] = .{ .at = at, .slot = v.slot };
                        r += 1;
                    },
                }
                at += op.width();
            }
            return p;
        }

        fn len(comptime ops: []const Op) usize {
            @setEvalBranchQuota(10 * ops.len + 1000);
            var n: usize = 0;
            for (ops) |op| n += op.width();
            return n;
        }

        fn relocCount(comptime ops: []const Op) usize {
            @setEvalBranchQuota(10 * ops.len + 1000);
            var n: usize = 0;
            for (ops) |op| n += @intFromBool(op == .map or op == .value);
            return n;
        }

        pub fn Program(comptime n: usize, comptime m: usize) type {
            return struct {
                insns: [n]Insn,
                relocs: [m]Reloc,

                /// The instructions with every slot filled in.
                pub fn link(comptime p: @This(), values: Values) [n]Insn {
                    var out = p.insns;
                    inline for (p.relocs) |reloc| out[reloc.at].imm = @field(values, @tagName(reloc.slot));
                    return out;
                }
            };
        }
    };
}

// ------------------------------------------------------------- syscalls ---

pub const Error = error{ BpfFailed, PermissionDenied, Unsupported };

fn call(cmd: BPF.Cmd, attr: *BPF.Attr, size: u32) Error!linux.fd_t {
    const rc = linux.bpf(cmd, attr, size);
    return switch (linux.errno(rc)) {
        .SUCCESS => @intCast(rc),
        .PERM, .ACCES => error.PermissionDenied,
        .NOSYS, .OPNOTSUPP => error.Unsupported,
        else => error.BpfFailed,
    };
}

pub fn createMap(map_type: BPF.MapType, comptime Key: type, comptime Value: type, max_entries: u32) Error!linux.fd_t {
    var attr: BPF.Attr = .{ .map_create = std.mem.zeroes(BPF.MapCreateAttr) };
    attr.map_create.map_type = @backingInt(map_type);
    attr.map_create.key_size = @sizeOf(Key);
    attr.map_create.value_size = @sizeOf(Value);
    attr.map_create.max_entries = max_entries;
    return call(.map_create, &attr, @sizeOf(BPF.MapCreateAttr));
}

/// Loads a program. On rejection the verifier's explanation is in `log`.
/// The first try keeps no log: a verifier log that outgrows its buffer
/// fails even a program the verifier accepts.
pub fn load(prog_type: BPF.ProgType, attach_type: BPF.AttachType, insns: []const Insn, log: []u8) Error!linux.fd_t {
    if (log.len > 0) log[0] = 0;
    return loadLogged(prog_type, attach_type, insns, &.{}) catch
        loadLogged(prog_type, attach_type, insns, log);
}

fn loadLogged(prog_type: BPF.ProgType, attach_type: BPF.AttachType, insns: []const Insn, log: []u8) Error!linux.fd_t {
    var attr: BPF.Attr = .{ .prog_load = std.mem.zeroes(BPF.ProgLoadAttr) };
    const license = "GPL";
    attr.prog_load.prog_type = @backingInt(prog_type);
    attr.prog_load.expected_attach_type = @backingInt(attach_type);
    attr.prog_load.insns = @intFromPtr(insns.ptr);
    attr.prog_load.insn_cnt = @intCast(insns.len);
    attr.prog_load.license = @intFromPtr(license.ptr);
    if (log.len > 0) {
        attr.prog_load.log_buf = @intFromPtr(log.ptr);
        attr.prog_load.log_size = @intCast(log.len);
        attr.prog_load.log_level = 1;
    }
    return call(.prog_load, &attr, @sizeOf(BPF.ProgLoadAttr));
}

/// Attaches `prog` to a cgroup. The attachment lasts as long as the
/// returned link fd: closing it, or exiting, detaches the program, so a
/// crashed relay never leaves connections redirected to nowhere.
pub fn attach(prog: linux.fd_t, cgroup: linux.fd_t, attach_type: BPF.AttachType) Error!linux.fd_t {
    var attr: BPF.Attr = .{ .link_create = .{ .prog_fd = prog, .target_fd = cgroup, .attach_type = @backingInt(attach_type), .flags = 0 } };
    return call(.link_create, &attr, @sizeOf(BPF.LinkCreateAttr));
}

/// Swaps the program behind `link` without a moment of detachment.
pub fn replace(link: linux.fd_t, prog: linux.fd_t) Error!void {
    var attr: BPF.Attr = .{ .link_update = .{ .link_fd = link, .new_prog_fd = prog, .flags = 0, .old_prog_fd = 0 } };
    _ = try call(.link_update, &attr, @sizeOf(BPF.LinkUpdateAttr));
}

pub fn lookup(map: linux.fd_t, key: anytype, value: anytype) bool {
    BPF.map_lookup_elem(map, std.mem.asBytes(key), std.mem.asBytes(value)) catch return false;
    return true;
}

pub fn update(map: linux.fd_t, key: anytype, value: anytype) Error!void {
    var attr: BPF.Attr = .{ .map_elem = std.mem.zeroes(BPF.MapElemAttr) };
    attr.map_elem.map_fd = map;
    attr.map_elem.key = @intFromPtr(key);
    attr.map_elem.result = .{ .value = @intFromPtr(value) };
    _ = try call(.map_update_elem, &attr, @sizeOf(BPF.MapElemAttr));
}

pub fn delete(map: linux.fd_t, key: anytype) void {
    BPF.map_delete_elem(map, std.mem.asBytes(key)) catch {};
}

// ---------------------------------------------------------------- tests ---

const testing = std.testing;

test "jumps resolve to labels, slots are patched" {
    const A = Assembler(enum { out }, enum { answer, table });
    const p = comptime A.assemble(&.{
        A.jump(.jeq, .r1, 0, .out),
        A.map(.r2, .table),
        A.value(.r0, .answer),
        A.i(.exit()),
        A.label(.out),
        A.i(.mov(.r0, 1)),
        A.i(.exit()),
    });
    try testing.expectEqual(@as(usize, 7), p.insns.len);
    try testing.expectEqual(@as(i16, 4), p.insns[0].off); // over map (2), value, exit
    const linked = p.link(.{ .answer = 42, .table = 7 });
    try testing.expectEqual(@as(i32, 7), linked[1].imm);
    try testing.expectEqual(@as(u4, BPF.PSEUDO_MAP_FD), linked[1].src);
    try testing.expectEqual(@as(i32, 42), linked[3].imm);
    try testing.expectEqual(@as(i32, 0), p.insns[3].imm); // the template is untouched
}
