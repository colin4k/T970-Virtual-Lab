// T970 Virtual Lab. QEMU only. No writes. Build with Zig 0.13.0.
const std = @import("std");
const u = std.os.uefi;
const Block = u.protocol.BlockIo;
var block: [4096]u8 align(4096) = undefined;

fn say(comptime msg: []const u8) void {
    const s = std.unicode.utf8ToUtf16LeStringLiteral(msg ++ "\r\n");
    _ = u.system_table.con_out.?.outputString(s);
}
fn read(io: *Block, offset: u64) bool {
    const m = io.media;
    if (m.block_size != 512 or !m.media_present or !m.read_only) return false;
    if (offset / 512 + 7 > m.last_block) return false;
    return io.readBlocks(m.media_id, offset / 512, block.len, &block) == .Success;
}
fn check(io: *Block) bool {
    if (!read(io, 0) or !std.mem.eql(u8, block[0..8], "T970LAB1")) return false;
    const mode = block[8];
    const count = std.mem.readInt(u32, block[12..16], .little);
    if (count != 87 or mode > 1) return false;
    // Private lab directory, not a Samsung PIT. Each row: id, group, start, count.
    var boot: u64 = 0;
    var dtbo: u64 = 0;
    for (0..count) |i| {
        const r = block[16 + i * 16 ..][0..16];
        const id = std.mem.readInt(u32, r[0..4], .little);
        if (std.mem.readInt(u32, r[4..8], .little) != 0) continue;
        const off = std.mem.readInt(u32, r[8..12], .little);
        const size = std.mem.readInt(u32, r[12..16], .little);
        if (id == 22 and size == 17408) boot = @as(u64, off) * 4096;
        if (id == 21 and size == 2560) dtbo = @as(u64, off) * 4096;
    }
    if (boot == 0 or dtbo == 0 or !read(io, boot)) return false;
    if (!std.mem.startsWith(u8, &block, if (mode == 0) "LAB-BOOT" else "ANDROID!")) return false;
    if (!read(io, dtbo)) return false;
    if (!std.mem.startsWith(u8, &block, if (mode == 0) "LAB-DTBO" else "\xd7\xb7\xab\x1e")) return false;
    if (mode == 1) say("T970:AP_HEADERS_OK") else say("T970:FIXTURE_OK");
    return true;
}
pub fn main() noreturn {
    say("T970:UEFI_ENTRY");
    const bs = u.system_table.boot_services.?;
    var handles: [64]u.Handle = undefined;
    var len: usize = @sizeOf(@TypeOf(handles));
    var ok = false;
    if (bs.locateHandle(.ByProtocol, &Block.guid, null, &len, &handles) == .Success) {
        for (handles[0 .. len / @sizeOf(u.Handle)]) |h| {
            var ptr: ?*anyopaque = null;
            if (bs.handleProtocol(h, &Block.guid, &ptr) != .Success) continue;
            if (check(@ptrCast(@alignCast(ptr.?)))) {
                ok = true;
                break;
            }
        }
    }
    if (!ok) say("T970:PROBE_FAILED");
    u.system_table.runtime_services.resetSystem(.ResetShutdown, .Success, 0, null);
}
