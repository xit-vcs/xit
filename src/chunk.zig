//! the implementation of object storage, which splits objects into chunks so
//! identical regions are stored once. object data lives in .xit/db, in maps
//! within each database moment.
//!
//! object-id->content maps each object id to its content. the object kind name
//! is stored as the readable key and the size comes from the value, so the
//! git-style header is never stored: it is hashed when an object is written and
//! rebuilt when one is read.
//!
//! an object that fits in a single chunk is stored inline: the value is a u32
//! object size followed by that chunk's record, written with a format tag. xitdb
//! records the tag's presence in the slot, so a reader tells an inline object
//! from a chunked one without reading anything. such a chunk is never shared,
//! because an object with the same content is the same object, and a chunk
//! ending at the end of a file rarely matches another's.
//!
//! every other object is a list. its first element is a blob of entries, one per
//! chunk: a u32 record size and the u64 offset just past that chunk. offsets are
//! stored at the end rather than the start so the last one is the object's size,
//! and so a binary search finds the chunk covering a position. the remaining
//! elements are slots pointing at the chunk records, in order. an empty object
//! has an empty entries blob and no slots.
//!
//! chunk-hash->record maps the hash of a chunk to its record, so an identical
//! chunk anywhere in the repo is stored once. a record is a u8 compress kind, a
//! u32 adler32 of the uncompressed chunk, then the payload, compressed with zlib
//! when attempted and it saves more than 1/16 of the chunk (chunked objects back
//! off compression after chunks that don't). integers are big endian.
//!
//! a record is named by the position of its xitdb byte array, and its payload
//! starts 8 bytes later, past the array's u64 length. reads seek straight to it,
//! and garbage collection matches an object's slot to a chunk map entry by it,
//! so a record is written through a writer rather than put: a short value is
//! packed into its slot and has no position at all. no position is stored,
//! though: objects reach their records through slots, which xitdb relocates when
//! the database is compacted, while sizes and offsets never change.
//!
//! how objects are written: fastcdc chooses boundaries from the content, so an
//! edit only disturbs the chunks around it. a gear hash rolls over the bytes and
//! cuts where it shares no one bits with a mask whose log2(avg_size) one bits
//! make a cut that likely per byte; normalization uses more one bits before
//! avg_size and fewer after, and min_size and max_size bound the result. each
//! chunk's record is written unless its hash is already there. the object id
//! isn't known until the content ends, so entries and slots are held until then,
//! which also keeps byte writers from interleaving. an object already in the map
//! is left alone.
//!
//! how objects are read: the kind and size come from the key and from either the
//! inline head or the last end offset, so reading a header touches no chunk. the
//! first read of content pairs each entry with its record's position, then
//! decompresses the chunk covering it into a one-chunk cache, checking size and
//! checksum. later reads within that chunk, the common case, read nothing.

const std = @import("std");
const hash = @import("./hash.zig");
const rp = @import("./repo.zig");
const obj = @import("./object.zig");

// reordering is a breaking change
const CompressKind = enum(u8) {
    none,
    zlib,
};

pub const FastCdcOpts = struct {
    min_size: usize,
    avg_size: usize,
    max_size: usize,
    normalization: Normalization,

    const Normalization = enum {
        level0,
        level1,
        level2,
        level3,
    };
};

fn FastCdc(comptime opts: FastCdcOpts) type {
    std.debug.assert(opts.min_size > 0);
    std.debug.assert(opts.min_size <= opts.avg_size);
    std.debug.assert(opts.avg_size <= opts.max_size);
    return struct {
        remaining: u64,

        const gear_hash = computeGearHash();
        // in some tests, avg_size will be very low, so we use @max
        // here so that a valid mask is still used
        const bits = std.math.log2(@max(opts.avg_size, 256));
        const normalization = @backingInt(opts.normalization);
        // thanks to https://github.com/nlfiedler/fastcdc-rs
        const masks: [26]u64 = .{
            0, // padding
            0, // padding
            0, // padding
            0, // padding
            0, // padding
            0x0000000001804110, // unused except for NC 3
            0x0000000001803110, // 64B
            0x0000000018035100, // 128B
            0x0000001800035300, // 256B
            0x0000019000353000, // 512B
            0x0000590003530000, // 1KB
            0x0000d90003530000, // 2KB
            0x0000d90103530000, // 4KB
            0x0000d90303530000, // 8KB
            0x0000d90313530000, // 16KB
            0x0000d90f03530000, // 32KB
            0x0000d90303537000, // 64KB
            0x0000d90703537000, // 128KB
            0x0000d90707537000, // 256KB
            0x0000d91707537000, // 512KB
            0x0000d91747537000, // 1MB
            0x0000d91767537000, // 2MB
            0x0000d93767537000, // 4MB
            0x0000d93777537000, // 8MB
            0x0000d93777577000, // 16MB
            0x0000db3777577000, // unused except for NC 3
        };
        comptime {
            // each mask's index is its number of one-bits
            for (masks, 0..) |mask, i| if (mask != 0) std.debug.assert(@popCount(mask) == i);
        }
        const mask_s = masks[bits + normalization];
        const mask_l = masks[bits - normalization];

        pub fn init(total_size: u64) FastCdc(opts) {
            return .{
                .remaining = total_size,
            };
        }

        pub fn next(self: *FastCdc(opts), reader: *std.Io.Reader, buffer: []u8) !?[]const u8 {
            if (self.remaining == 0) {
                return null;
            } else {
                const chunk = try self.read(reader, buffer);
                self.remaining -= chunk.len;
                return chunk;
            }
        }

        fn read(self: FastCdc(opts), reader: *std.Io.Reader, buffer: []u8) ![]const u8 {
            const remaining: usize = @intCast(@min(self.remaining, opts.max_size));
            if (remaining <= opts.min_size) {
                try reader.readSliceAll(buffer[0..remaining]);
                return buffer[0..remaining];
            }

            const center = @min(remaining, opts.avg_size);

            var index = opts.min_size - 1;
            try reader.readSliceAll(buffer[0..index]);

            // scan the reader's buffered bytes a slice at a time. the small
            // mask is used up to `center` and the large mask after, so the
            // slice is capped at `center` to switch masks at the right byte.
            var h: u64 = 0;
            while (index < remaining) {
                const in_small_zone = index < center;
                const end = if (in_small_zone) center else remaining;
                const mask = if (in_small_zone) mask_s else mask_l;
                const available = try reader.peekGreedy(1);
                const limit = @min(available.len, end - index);
                for (available[0..limit], 1..) |byte, tossed| {
                    buffer[index] = byte;
                    h = (h << 1) +% gear_hash[byte];
                    index += 1;
                    if (h & mask == 0) {
                        reader.toss(tossed);
                        return buffer[0..index];
                    }
                }
                reader.toss(limit);
            }

            return buffer[0..index];
        }

        fn computeGearHash() [256]u64 {
            @setEvalBranchQuota(1_000_000);
            var nums: [256]u64 = undefined;
            for (&nums, 0..) |*num, i| {
                var seed: [64]u8 = @splat(0);
                @memset(&seed, i);

                var buffer: [std.crypto.hash.Md5.digest_length]u8 = @splat(0);
                std.crypto.hash.Md5.hash(&seed, &buffer, .{});

                num.* = std.mem.readInt(u64, buffer[0..8], .big);
            }
            return nums;
        }
    };
}

test "fastcdc all zeros" {
    const opts = FastCdcOpts{
        .min_size = 1024,
        .avg_size = 2048,
        .max_size = 4096,
        .normalization = .level1,
    };
    const zero_buffer: [opts.max_size * 3]u8 = @splat(0);
    var reader = std.Io.Reader.fixed(&zero_buffer);
    var iter = FastCdc(opts).init(zero_buffer.len);
    var chunk_buffer: [opts.max_size]u8 = @splat(0);
    while (try iter.next(&reader, &chunk_buffer)) |chunk| {
        try std.testing.expectEqual(opts.max_size, chunk.len);
    }
}

test "fastcdc sekien 16k chunks" {
    const opts = FastCdcOpts{
        .min_size = 4096,
        .avg_size = 16384,
        .max_size = 65535,
        .normalization = .level1,
    };
    const buffer = @embedFile("test/data/SekienAkashita.jpg");
    var reader = std.Io.Reader.fixed(buffer);
    var iter = FastCdc(opts).init(buffer.len);
    var chunk_buffer: [opts.max_size]u8 = @splat(0);
    const expected_lengths = [_]usize{
        21326,
        17140,
        28084,
        18217,
        24699,
    };
    for (expected_lengths) |expected_length| {
        const actual_chunk = (try iter.next(&reader, &chunk_buffer)).?;
        try std.testing.expectEqual(expected_length, actual_chunk.len);
    }
    try std.testing.expectEqual(0, iter.remaining);
}

test "fastcdc sekien 32k chunks" {
    const opts = FastCdcOpts{
        .min_size = 8192,
        .avg_size = 32768,
        .max_size = 131072,
        .normalization = .level1,
    };
    const buffer = @embedFile("test/data/SekienAkashita.jpg");
    var reader = std.Io.Reader.fixed(buffer);
    var iter = FastCdc(opts).init(buffer.len);
    var chunk_buffer: [opts.max_size]u8 = @splat(0);
    const expected_lengths = [_]usize{
        66550,
        42916,
    };
    for (expected_lengths) |expected_length| {
        const actual_chunk = (try iter.next(&reader, &chunk_buffer)).?;
        try std.testing.expectEqual(expected_length, actual_chunk.len);
    }
    try std.testing.expectEqual(0, iter.remaining);
}

test "fastcdc sekien 64k chunks" {
    const opts = FastCdcOpts{
        .min_size = 16384,
        .avg_size = 65536,
        .max_size = 262144,
        .normalization = .level1,
    };
    const buffer = @embedFile("test/data/SekienAkashita.jpg");
    var reader = std.Io.Reader.fixed(buffer);
    var iter = FastCdc(opts).init(buffer.len);
    var chunk_buffer: [opts.max_size]u8 = @splat(0);
    const expected_lengths = [_]usize{
        109466,
    };
    for (expected_lengths) |expected_length| {
        const actual_chunk = (try iter.next(&reader, &chunk_buffer)).?;
        try std.testing.expectEqual(expected_length, actual_chunk.len);
    }
    try std.testing.expectEqual(0, iter.remaining);
}

// the fixed-size header at the start of every chunk record:
// the compress kind and the adler32 checksum of the uncompressed chunk
const chunk_record_header_size = @sizeOf(CompressKind) + @sizeOf(u32);

// a chunked object is stored as a list. its first element is a blob with one
// (record size, end offset) entry per chunk, and the rest are slots pointing at
// the chunk records. positions change when the database is compacted, and as
// slots xitdb relocates them itself; sizes and offsets never change. an empty
// object is a chunked object with no chunks.
const stored_entry_size = @sizeOf(u32) + @sizeOf(u64);

// once loaded, chunk info entries hold the location of each chunk record and
// its end position within the object.
const ChunkEntry = struct {
    position: u64,
    size: u32,
    end_offset: u64,
};

// an object that fits in one chunk is stored as its own value: its size, then
// the chunk record. the value carries a format tag, which xitdb records in the
// slot, so it can be told apart from chunk info without reading anything.
// such a chunk is never shared: an object with the same content is the same
// object, and a chunk ending at the end of a file rarely matches another's.
const inline_format_tag = "in".*;
const inline_size_len = @sizeOf(u32);

const ChunkLocation = struct {
    position: u64,
    size: u32,
};

// Return the position of a chunk record's xitdb byte-array header, which
// identifies the record. a record must be written with a byte writer rather
// than `put`, because a short value is kept in its slot and has no position.
pub fn chunkRecordPosition(cursor: anytype) !u64 {
    const slot = try cursor.slot();
    if (slot.tag != .bytes) return error.UnexpectedTag;
    return slot.value;
}

// build a chunk record in `buffer`: the record header followed by the
// chunk itself, compressed only if that saves more than 1/16 of the chunk
fn makeChunkRecord(
    compress_chunks: bool,
    allocator: std.mem.Allocator,
    chunk: []const u8,
    buffer: []u8,
    flate_buf: *[]u8,
) ![]const u8 {
    var kind = CompressKind.none;
    var payload_len = chunk.len;
    const payload_buffer = buffer[chunk_record_header_size..];

    const len_maybe = compress: {
        // tiny chunks are skipped, both because they can't shrink and because
        // the compressor requires an output buffer larger than 8 bytes.
        if (!compress_chunks or chunk.len <= 8) break :compress null;
        // allocated on first use, since objects that already exist are never compressed
        if (flate_buf.len == 0) flate_buf.* = try allocator.alloc(u8, std.compress.flate.max_window_len);

        var payload_writer = std.Io.Writer.fixed(payload_buffer[0..chunk.len]);
        var zlib_stream = std.compress.flate.Compress.init(&payload_writer, flate_buf.*, .zlib, .default) catch break :compress null;
        zlib_stream.writer.writeAll(chunk) catch break :compress null;
        zlib_stream.finish() catch break :compress null;
        if (payload_writer.end >= chunk.len - chunk.len / 16) break :compress null;

        break :compress payload_writer.end;
    };

    if (len_maybe) |len| {
        kind = .zlib;
        payload_len = len;
    } else {
        @memcpy(payload_buffer[0..chunk.len], chunk);
    }

    buffer[0] = @backingInt(kind);
    std.mem.writeInt(u32, buffer[1..chunk_record_header_size], std.hash.Adler32.hash(chunk), .big);
    return buffer[0 .. chunk_record_header_size + payload_len];
}

pub fn writeChunks(
    comptime repo_opts: rp.RepoOpts(.xit),
    state: rp.Repo(.xit, repo_opts).State(.read_write),
    allocator: std.mem.Allocator,
    hashed: anytype,
    object_len: u64,
    object_kind_name: []const u8,
    object_hash_bytes: *[hash.byteLen(repo_opts.hash)]u8,
) !void {
    const DB = rp.Repo(.xit, repo_opts).DB;

    // the oid isn't known until the end, so a chunked object's entries and record slots are kept until then
    var entries = std.Io.Writer.Allocating.init(allocator);
    defer entries.deinit();
    var record_slots: std.ArrayList(@import("xitdb").Slot) = .empty;
    defer record_slots.deinit(allocator);

    // heap-allocated scratch space sized to at most the object length so large
    // chunk sizes don't bloat the stack and small objects allocate very little.
    // the value buffer leaves room for the size that precedes an inline record,
    // and it and the compressor's window are only allocated once a record is built.
    const max_chunk: usize = @intCast(@min(object_len, repo_opts.extra.chunk_opts.max_size));
    const chunk_buffer = try allocator.alloc(u8, max_chunk);
    defer allocator.free(chunk_buffer);
    const value_len = inline_size_len + chunk_record_header_size + max_chunk;
    var value_buffer: []u8 = &.{};
    defer allocator.free(value_buffer);
    var flate_buf: []u8 = &.{};
    defer allocator.free(flate_buf);

    var iter = FastCdc(repo_opts.extra.chunk_opts).init(object_len);
    var chunk_maybe = try iter.next(&hashed.reader, chunk_buffer);

    // when the first chunk is also the last, the object is stored inline. its record
    // is built after the existence check below, since building it compresses the chunk.
    const inline_chunk_maybe: ?[]const u8 = if (chunk_maybe) |chunk|
        (if (iter.remaining == 0) chunk else null)
    else
        null;

    // otherwise its chunks and their locations are written as part of the repo transaction
    if (chunk_maybe != null and inline_chunk_maybe == null) {
        const chunk_map_cursor = try state.extra.moment.putCursor(hash.hashInt(repo_opts.hash, "chunk-hash->record"));
        const chunk_map = try DB.CountedHashMap(.read_write).init(chunk_map_cursor);
        var end_offset: u64 = 0;
        var skip_limit: u32 = 0;
        var skip_remaining: u32 = 0;
        while (chunk_maybe) |chunk| : (chunk_maybe = try iter.next(&hashed.reader, chunk_buffer)) {
            // hash the chunk
            var chunk_hash_bytes: [hash.byteLen(repo_opts.hash)]u8 = @splat(0);
            hash.hashBuffer(repo_opts.hash, chunk, &chunk_hash_bytes);
            const chunk_hash_int = hash.bytesToInt(repo_opts.hash, &chunk_hash_bytes);

            // write the chunk record unless it already exists
            const record_slot, const record_size: u64 = if (try chunk_map.getCursor(chunk_hash_int)) |chunk_cursor|
                .{ try chunk_cursor.slot(), try chunk_cursor.count() }
            else blk: {
                if (value_buffer.len == 0) value_buffer = try allocator.alloc(u8, value_len);
                // after incompressible chunks, skip compression for up to 64 newly
                // written chunks before probing again; skipped chunks stay
                // uncompressed if shared later
                const try_compress = repo_opts.extra.compress_chunks and skip_remaining == 0;
                const record = try makeChunkRecord(try_compress, allocator, chunk, value_buffer[inline_size_len..], &flate_buf);
                if (skip_remaining > 0) {
                    skip_remaining -= 1;
                } else if (try_compress and chunk.len > 8) {
                    if (record[0] == @backingInt(CompressKind.zlib)) {
                        skip_limit = 0;
                    } else {
                        skip_limit = if (skip_limit == 0) 1 else @min(skip_limit * 2, 64);
                        skip_remaining = skip_limit;
                    }
                }
                var chunk_cursor = try chunk_map.putCursor(chunk_hash_int);
                var record_writer = try chunk_cursor.writer(&.{});
                try record_writer.interface.writeAll(record);
                try record_writer.finish();
                break :blk .{ try chunk_cursor.slot(), record.len };
            };
            try record_slots.append(allocator, record_slot);

            // write the record's size and the chunk's end offset.
            // note: we are storing the offset at the *end* of this chunk.
            // this is useful so we can find the total size of the object
            // by looking at the last offset.
            end_offset += chunk.len;
            try entries.writer.writeInt(u32, @intCast(record_size), .big);
            try entries.writer.writeInt(u64, end_offset, .big);
        }
    }

    hashed.hasher.final(object_hash_bytes);
    const object_hash = hash.bytesToInt(repo_opts.hash, object_hash_bytes);

    // an object that already exists has its content stored. every commit
    // writes all of its trees, so rewriting them would grow the database each time.
    if (try state.extra.moment.getCursor(hash.hashInt(repo_opts.hash, "object-id->content"))) |existing_cursor| {
        const existing = try DB.CountedHashMap(.read_only).init(existing_cursor);
        if (try existing.getCursor(object_hash) != null) return;
    }

    // the content is written after every chunk record is finished, because
    // xitdb byte writers must be contiguous and cannot be interleaved.
    const object_map_cursor = try state.extra.moment.putCursor(hash.hashInt(repo_opts.hash, "object-id->content"));
    const object_map = try DB.CountedHashMap(.read_write).init(object_map_cursor);
    try object_map.putKey(object_hash, .{ .bytes = object_kind_name });

    if (inline_chunk_maybe) |chunk| {
        if (value_buffer.len == 0) value_buffer = try allocator.alloc(u8, value_len);
        const record = try makeChunkRecord(repo_opts.extra.compress_chunks, allocator, chunk, value_buffer[inline_size_len..], &flate_buf);
        std.mem.writeInt(u32, value_buffer[0..inline_size_len], @intCast(object_len), .big);
        try object_map.put(object_hash, .{ .bytes_object = .{ .value = value_buffer[0 .. inline_size_len + record.len], .format_tag = inline_format_tag } });
        return;
    }

    // an empty object has no chunks, so its entries are empty and there are no slots
    const list = try DB.ArrayList(.read_write).init(try object_map.putCursor(object_hash));
    try list.append(.{ .bytes = entries.written() });
    for (record_slots.items) |slot| try list.append(.{ .slot = slot });
}

// find the index of the chunk covering `position` in the object, or null if
// the position is past the last chunk. binary search for the first chunk whose
// end offset is greater than the position.
fn findChunkIndex(
    chunk_info: []const ChunkEntry,
    position: u64,
) ?usize {
    var left: usize = 0;
    var right: usize = chunk_info.len;
    while (left < right) {
        const mid = left + ((right - left) / 2);
        if (position < chunk_info[mid].end_offset) {
            right = mid;
        } else {
            left = mid + 1;
        }
    }

    return if (left < chunk_info.len) left else null;
}

// read the chunk record that starts at `position` into `record_buffer`,
// decompress it into `buf` if necessary, and check it against the expected
// size and the checksum
fn readRecord(
    comptime repo_opts: rp.RepoOpts(.xit),
    db: *rp.Repo(.xit, repo_opts).DB,
    position: u64,
    record_size: u32,
    chunk_size: usize,
    record_buffer: []u8,
    buf: []u8,
) !void {
    if (record_size < chunk_record_header_size or record_size > record_buffer.len or chunk_size > buf.len) return error.WrongChunkSize;
    var reader = db.core.reader();
    try reader.seekTo(position);
    try reader.interface.readSliceAll(record_buffer[0..record_size]);
    const record = record_buffer[0..record_size];

    const compress_kind = std.enums.fromInt(CompressKind, record[0]) orelse return error.InvalidEnumTag;
    const expected_checksum = std.mem.readInt(u32, record[@sizeOf(CompressKind)..chunk_record_header_size], .big);
    const payload = record[chunk_record_header_size..];

    const chunk = switch (compress_kind) {
        .none => payload,
        .zlib => zlib: {
            var payload_reader = std.Io.Reader.fixed(payload);
            // without a buffer of its own, the stream decompresses straight
            // into `buf`, which holds the whole chunk and so all of its history
            var zlib_stream: std.compress.flate.Decompress = .init(&payload_reader, .zlib, &.{});
            var chunk_writer = std.Io.Writer.fixed(buf);
            const size = try zlib_stream.reader.streamRemaining(&chunk_writer);
            break :zlib buf[0..size];
        },
    };

    if (chunk.len != chunk_size) return error.WrongChunkSize;
    if (std.hash.Adler32.hash(chunk) != expected_checksum) return error.WrongChunkChecksum;

    // an uncompressed payload still points into the record, so copy it
    if (compress_kind == .none) @memcpy(buf[0..chunk.len], chunk);
}

pub fn ChunkObjectReader(comptime repo_opts: rp.RepoOpts(.xit)) type {
    return struct {
        db: *rp.Repo(.xit, repo_opts).DB,
        allocator: std.mem.Allocator,
        content_cursor: rp.Repo(.xit, repo_opts).DB.Cursor(.read_only),
        // the object's chunk info entries (chunk location + end offset), built
        // in memory on the first read. It's tiny compared to the object
        // (one entry per chunk, and chunks are thousands of bytes).
        chunk_info: ?[]ChunkEntry,
        // where the record of an inline object is, instead of chunk info
        inline_record: ?ChunkLocation,
        position: u64,
        header: obj.ObjectHeader,
        // the most recently decompressed chunk and the object range it covers,
        // so reads within one chunk (the common case) are plain memcpys instead
        // of re-reading and re-decompressing it each time. it and the buffer its
        // records are read into are allocated on the first read, because many
        // objects are only opened for their header.
        chunk_cache: []u8,
        record_buffer: []u8,
        cache_start: u64,
        cache_end: u64,

        pub fn init(
            state: rp.Repo(.xit, repo_opts).State(.read_only),
            _: std.Io,
            allocator: std.mem.Allocator,
            oid: *const [hash.hexLen(repo_opts.hash)]u8,
        ) !ChunkObjectReader(repo_opts) {
            // object map
            const object_map_cursor = (try state.extra.moment.getCursor(hash.hashInt(repo_opts.hash, "object-id->content"))) orelse return error.ObjectNotFound;
            const object_map = try rp.Repo(.xit, repo_opts).DB.CountedHashMap(.read_only).init(object_map_cursor);
            var kv_pair = (try object_map.getKeyValuePair(try hash.hexToInt(repo_opts.hash, oid))) orelse return error.ObjectNotFound;

            // object kind name
            var object_kind_name_buffer: [8]u8 = @splat(0);
            const object_kind_name = try kv_pair.key_cursor.readBytes(&object_kind_name_buffer);

            // object size
            var inline_record: ?ChunkLocation = null;
            const value_slot = try kv_pair.value_cursor.slot();
            const object_size = if (value_slot.full) blk: {
                // a tagged value is an inline object. one read gets the byte
                // array's length and the object size in front of the record.
                if (value_slot.tag != .bytes) return error.UnexpectedTag;
                var head: [@sizeOf(u64) + inline_size_len]u8 = undefined;
                var reader = state.core.db.core.reader();
                try reader.seekTo(value_slot.value);
                try reader.interface.readSliceAll(&head);
                const value_size = std.mem.readInt(u64, head[0..@sizeOf(u64)], .big);
                const record_size = std.math.cast(u32, std.math.sub(u64, value_size, inline_size_len) catch return error.WrongChunkSize) orelse return error.WrongChunkSize;
                inline_record = .{ .position = value_slot.value + head.len, .size = record_size };
                break :blk std.mem.readInt(u32, head[@sizeOf(u64)..], .big);
            } else blk: {
                // a chunked object. the last end offset in its entries is the object size.
                const list = try rp.Repo(.xit, repo_opts).DB.ArrayList(.read_only).init(kv_pair.value_cursor);
                var entries_cursor = (try list.getCursor(0)) orelse return error.WrongChunkInfoSize;
                var read_buffer: [@sizeOf(u64)]u8 = undefined;
                var reader = try entries_cursor.reader(&read_buffer);
                if (reader.size == 0) break :blk 0;
                if (reader.size < stored_entry_size or reader.size % stored_entry_size != 0) return error.WrongChunkInfoSize;
                try reader.seekTo(reader.size - @sizeOf(u64));
                break :blk try reader.interface.takeInt(u64, .big);
            };

            return .{
                .db = &state.core.db,
                .allocator = allocator,
                .content_cursor = kv_pair.value_cursor,
                .chunk_info = null,
                .inline_record = inline_record,
                .position = 0,
                .header = .{
                    .kind = try obj.ObjectKind.init(object_kind_name),
                    .size = object_size,
                },
                .chunk_cache = &.{},
                .record_buffer = &.{},
                .cache_start = 0,
                .cache_end = 0,
            };
        }

        pub fn deinit(self: *ChunkObjectReader(repo_opts), _: std.Io, allocator: std.mem.Allocator) void {
            if (self.chunk_info) |chunk_info| allocator.free(chunk_info);
            allocator.free(self.chunk_cache);
            allocator.free(self.record_buffer);
        }

        pub fn read(self: *ChunkObjectReader(repo_opts), buf: []u8) !usize {
            var size: usize = 0;
            while (size < buf.len) {
                const read_size = try self.readStep(buf[size..]);
                if (read_size == 0) {
                    break;
                }
                size += read_size;
                self.position += read_size;
            }
            return size;
        }

        fn readStep(self: *ChunkObjectReader(repo_opts), buf: []u8) !usize {
            if (buf.len == 0) return 0;

            // load the chunk that covers the current position when it falls
            // outside the cached range
            if (self.position < self.cache_start or self.position >= self.cache_end) {
                if (self.position >= self.header.size) return 0;

                // no chunk can be larger than the object itself, so small objects
                // (the common case for trees and commits) get small buffers.
                // add 1 so streamRemaining can drain a full-sized chunk
                if (self.chunk_cache.len == 0) {
                    const max_chunk_size: usize = @intCast(@min(self.header.size, repo_opts.extra.chunk_opts.max_size));
                    const record_buffer = try self.allocator.alloc(u8, chunk_record_header_size + max_chunk_size);
                    errdefer self.allocator.free(record_buffer);
                    self.chunk_cache = try self.allocator.alloc(u8, max_chunk_size + 1);
                    self.record_buffer = record_buffer;
                }

                // an inline object is a single record covering the whole object
                if (self.inline_record) |location| {
                    const object_size = std.math.cast(usize, self.header.size) orelse return error.WrongChunkSize;
                    try readRecord(repo_opts, self.db, location.position, location.size, object_size, self.record_buffer, self.chunk_cache);
                    self.cache_start = 0;
                    self.cache_end = self.header.size;
                } else {
                    // build the chunk info in memory the first time it's needed, pairing
                    // each stored entry with the position of the record its slot points at
                    const chunk_info = self.chunk_info orelse blk: {
                        const list = try rp.Repo(.xit, repo_opts).DB.ArrayList(.read_only).init(self.content_cursor);
                        var entries_cursor = (try list.getCursor(0)) orelse return error.WrongChunkInfoSize;
                        // read the entries in one call. small reads aren't served from a buffer.
                        var reader = try entries_cursor.reader(&.{});
                        const entries = try self.allocator.alloc(u8, std.math.cast(usize, reader.size) orelse return error.WrongChunkInfoSize);
                        defer self.allocator.free(entries);
                        try reader.interface.readSliceAll(entries);
                        const chunk_count = entries.len / stored_entry_size;
                        if (entries.len % stored_entry_size != 0 or chunk_count + 1 != try list.count()) return error.WrongChunkInfoSize;
                        const chunk_info = try self.allocator.alloc(ChunkEntry, chunk_count);
                        errdefer self.allocator.free(chunk_info);
                        var records = try list.iteratorFrom(1);
                        for (0..chunk_count) |index| {
                            const record_cursor = (try records.next()) orelse return error.WrongChunkInfoSize;
                            const stored = entries[index * stored_entry_size ..][0..stored_entry_size];
                            chunk_info[index] = .{
                                .position = try chunkRecordPosition(record_cursor),
                                .size = std.mem.readInt(u32, stored[0..@sizeOf(u32)], .big),
                                .end_offset = std.mem.readInt(u64, stored[@sizeOf(u32)..], .big),
                            };
                        }
                        self.chunk_info = chunk_info;
                        break :blk chunk_info;
                    };

                    const chunk_index = findChunkIndex(chunk_info, self.position) orelse return error.WrongChunkInfoSize;
                    const entry = chunk_info[chunk_index];
                    if (entry.end_offset > self.header.size) return error.WrongChunkSize;
                    const object_offset = if (chunk_index == 0) 0 else chunk_info[chunk_index - 1].end_offset;
                    // offsets come from the database, so a damaged entry must be an error, not a panic
                    const chunk_size = std.math.cast(usize, std.math.sub(u64, entry.end_offset, object_offset) catch return error.WrongChunkSize) orelse return error.WrongChunkSize;
                    try readRecord(repo_opts, self.db, entry.position + @sizeOf(u64), entry.size, chunk_size, self.record_buffer, self.chunk_cache);
                    self.cache_start = object_offset;
                    self.cache_end = entry.end_offset;
                }
                if (self.position < self.cache_start or self.position >= self.cache_end) return error.WrongChunkSize;
            }

            // serve straight from the cache
            const off: usize = @intCast(self.position - self.cache_start);
            const avail: usize = @intCast(self.cache_end - self.position);
            const read_size = @min(buf.len, avail);
            @memcpy(buf[0..read_size], self.chunk_cache[off .. off + read_size]);
            return read_size;
        }

        pub fn reset(self: *ChunkObjectReader(repo_opts)) !void {
            try self.seekTo(0);
        }

        pub fn seekTo(self: *ChunkObjectReader(repo_opts), offset: u64) !void {
            self.position = offset;
        }

        pub fn skipBytes(self: *ChunkObjectReader(repo_opts), num_bytes: u64) void {
            self.position +|= num_bytes;
        }
    };
}
