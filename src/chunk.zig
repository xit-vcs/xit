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

// precomputed gear hash table: first 8 bytes (big-endian) of MD5([i] * 64) for i in 0..256
const gear_hash = [256]u64{
    0x3b5d3c7d207e37dc, 0x784d68ba91123086, 0xcd52880f882e7298, 0xeacf8e4e19fdcca7,
    0xc31f385dfbd1632b, 0x1d5f27001e25abe6, 0x83130bde3c9ad991, 0xc4b225676e9b7649,
    0xaa329b29e08eb499, 0xb67fcbd21e577d58, 0x0027baaada2acf6b, 0xe3ef2d5ac73c2226,
    0x0890f24d6ed312b7, 0xa809e036851d7c7e, 0xf0a6fe5e0013d81b, 0x1d026304452cec14,
    0x03864632648e248f, 0xcdaacf3dcd92b9b4, 0xf5e012e63c187856, 0x8862f9d3821c00b6,
    0xa82f7338750f6f8a, 0x1e583dc6c1cb0b6f, 0x7a3145b69743a7f1, 0xabb20fee404807eb,
    0xb14b3cfe07b83a5d, 0xb9dc27898adb9a0f, 0x3703f5e91baa62be, 0xcf0bb866815f7d98,
    0x3d9867c41ea9dcd3, 0x1be1fa65442bf22c, 0x14300da4c55631d9, 0xe698e9cbc6545c99,
    0x4763107ec64e92a5, 0xc65821fc65696a24, 0x76196c064822f0b7, 0x485be841f3525e01,
    0xf652bc9c85974ff5, 0xcad8352face9e3e9, 0x2a6ed1dceb35e98e, 0xc6f483badc11680f,
    0x3cfd8c17e9cf12f1, 0x89b83c5e2ea56471, 0xae665cfd24e392a9, 0xec33c4e504cb8915,
    0x3fb9b15fc9fe7451, 0xd7fd1fd1945f2195, 0x31ade0853443efd8, 0x255efc9863e1e2d2,
    0x10eab6008d5642cf, 0x46f04863257ac804, 0xa52dc42a789a27d3, 0xdaaadf9ce77af565,
    0x6b479cd53d87febb, 0x6309e2d3f93db72f, 0xc5738ffbaa1ff9d6, 0x6bd57f3f25af7968,
    0x67605486d90d0a4a, 0xe14d0b9663bfbdae, 0xb7bbd8d816eb0414, 0xdef8a4f16b35a116,
    0xe7932d85aaaffed6, 0x08161cbae90cfd48, 0x855507beb294f08b, 0x91234ea6ffd399b2,
    0xad70cf4b2435f302, 0xd289a97565bc2d27, 0x8e558437ffca99de, 0x96d2704b7115c040,
    0x0889bbcdfc660e41, 0x5e0d4e67dc92128d, 0x72a9f8917063ed97, 0x438b69d409e016e3,
    0xdf4fed8a5d8a4397, 0x00f41dcf41d403f7, 0x4814eb038e52603f, 0x9dafbacc58e2d651,
    0xfe2f458e4be170af, 0x4457ec414df6a940, 0x06e62f1451123314, 0xbd1014d173ba92cc,
    0xdef318e25ed57760, 0x9fea0de9dfca8525, 0x459de1e76c20624b, 0xaeec189617e2d666,
    0x126a2c06ab5a83cb, 0xb1321532360f6132, 0x65421503dbb40123, 0x2d67c287ea089ab3,
    0x6c93bff5a56bd6b6, 0x4ffb2036cab6d98d, 0xce7b785b1be7ad4f, 0xedb42ef6189fd163,
    0xdc905288703988f6, 0x365f9c1d2c691884, 0xc640583680d99bfe, 0x3cd4624c07593ec6,
    0x7f1ea8d85d7c5805, 0x014842d480b57149, 0x0b649bcb5a828688, 0xbcd5708ed79b18f0,
    0xe987c862fbd2f2f0, 0x982731671f0cd82c, 0xbaf13e8b16d8c063, 0x8ea3109cbd951bba,
    0xd141045bfb385cad, 0x2acbc1a0af1f7d30, 0xe6444d89df03bfdf, 0xa18cc771b8188ff9,
    0x9834429db01c39bb, 0x214add07fe086a1f, 0x8f07c19b1f6b3ff9, 0x56a297b1bf4ffe55,
    0x94d558e493c54fc7, 0x40bfc24c764552cb, 0x931a706f8a8520cb, 0x32229d322935bd52,
    0x2560d0f5dc4fefaf, 0x9dbcc48355969bb6, 0x0fd81c3985c0b56a, 0xe03817e1560f2bda,
    0xc1bb4f81d892b2d5, 0xb0c4864f4e28d2d7, 0x3ecc49f9d9d6c263, 0x51307e99b52ba65e,
    0x8af2b688da84a752, 0xf5d72523b91b20b6, 0x6d95ff1ff4634806, 0x562f21555458339a,
    0xc0ce47f889336346, 0x487823e5089b40d8, 0xe4727c7ebc6d9592, 0x5a8f7277e94970ba,
    0xfca2f406b1c8bb50, 0x5b1f8a95f1791070, 0xd304af9fc9028605, 0x5440ab7fc930e748,
    0x312d25fbca2ab5a1, 0x10f4a4b234a4d575, 0x90301d55047e7473, 0x3b6372886c61591e,
    0x293402b77c444e06, 0x451f34a4d3e97dd7, 0x3158d814d81bc57b, 0x034942425b9bda69,
    0xe2032ff9e532d9bb, 0x62ae066b8b2179e5, 0x9545e10c2f8d71d8, 0x7ff7483eb2d23fc0,
    0x00945fcebdc98d86, 0x8764bbbe99b26ca2, 0x1b1ec62284c0bfc3, 0x58e0fcc4f0aa362b,
    0x5f4abefa878d458d, 0xfd74ac2f9607c519, 0xa4e3fb37df8cbfa9, 0xbf697e43cac574e5,
    0x86f14a3f68f4cd53, 0x24a23d076f1ce522, 0xe725cd8048868cc8, 0xbf3c729eb2464362,
    0xd8f6cd57b3cc1ed8, 0x6329e52425541577, 0x62aa688ad5ae1ac0, 0x0a242566269bf845,
    0x168b1a4753aca74b, 0xf789afefff2e7e3c, 0x6c3362093b6fccdb, 0x4ce8f50bd28c09b2,
    0x006a2db95ae8aa93, 0x975b0d623c3d1a8c, 0x18605d3935338c5b, 0x5bb6f6136cad3c71,
    0x0f53a20701f8d8a6, 0xab8c5ad2e7e93c67, 0x40b5ac5127acaa29, 0x8c7bf63c2075895f,
    0x78bd9f7e014a805c, 0xb2c9e9f4f9c8c032, 0xefd6049827eb91f3, 0x2be459f482c16fbd,
    0xd92ce0c5745aaa8c, 0x0aaa8fb298d965b9, 0x2b37f92c6c803b15, 0x8c54a5e94e0f0e78,
    0x95f9b6e90c0a3032, 0xe7939faa436c7874, 0xd16bfe8f6a8a40c9, 0x44982b86263fd2fa,
    0xe285fb39f984e583, 0x779a8df72d7619d3, 0xf2d79a8de8d5dd1e, 0xd1037354d66684e2,
    0x004c82a4e668a8e5, 0x31d40a7668b044e6, 0xd70578538bd02c11, 0xdb45431078c5f482,
    0x977121bb7f6a51ad, 0x73d5ccbd34eff8dd, 0xe437a07d356e17cd, 0x47b2782043c95627,
    0x9fb251413e41d49a, 0xccd70b60652513d3, 0x1c95b31e8a1b49b2, 0xcae73dfd1bcb4c1b,
    0x34d98331b1f5b70f, 0x784e39f22338d92f, 0x18613d4a064df420, 0xf1d8dae25f0bcebe,
    0x33f77c15ae855efc, 0x3c88b3b912eb109c, 0x956a2ec96bafeea5, 0x1aa005b5e0ad0e87,
    0x5500d70527c4bb8e, 0xe36c57196421cc44, 0x13c4d286cc36ee39, 0x5654a23d818b2a81,
    0x77b1dc13d161abdc, 0x734f44de5f8d5eb5, 0x60717e174a6c89a2, 0xd47d9649266a211e,
    0x5b13a4322bb69e90, 0xf7669609f8b5fc3c, 0x21e6ac55bedcdac9, 0x9b56b62b61166dea,
    0xf48f66b939797e9c, 0x35f332f9c0e6ae9a, 0xcc733f6a9a878db0, 0x3da161e41cc108c2,
    0xb7d74ae535914d51, 0x4d493b0b11d36469, 0xce264d1dfba9741a, 0xa9d1f2dc7436dc06,
    0x70738016604c2a27, 0x231d36e96e93f3d5, 0x7666881197838d19, 0x4a2a83090aaad40c,
    0xf1e761591668b35d, 0x7363236497f730a7, 0x301080e37379dd4d, 0x502dea2971827042,
    0xc2c5eb858f32625f, 0x786afb9edfafbdff, 0xdaee0d868490b2a4, 0x617366b3268609f6,
    0xae0e35a0fe46173e, 0xd1a07de93e824f11, 0x079b8b115ea4cca8, 0x93a99274558faebb,
    0xfb1e6e22e08a03b3, 0xea635fdba3698dd0, 0xcf53659328503a5c, 0xcde3b31e6fd5d780,
    0x8e3e4221d3614413, 0xef14d0d86bf1a22c, 0xe1d830d3f16c5ddb, 0xaabd2b2a451504e1,
};

fn FastCdc(comptime opts: FastCdcOpts) type {
    std.debug.assert(opts.min_size > 0);
    std.debug.assert(opts.min_size <= opts.avg_size);
    std.debug.assert(opts.avg_size <= opts.max_size);
    return struct {
        remaining: u64,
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

fn ensureBuffer(allocator: std.mem.Allocator, buf: *[]u8, min_len: usize) !void {
    if (buf.len >= min_len) return;
    const new_len = @max(min_len, buf.len *| 2);
    if (buf.len > 0) allocator.free(buf.*);
    buf.* = &.{};
    buf.* = try allocator.alloc(u8, new_len);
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
        try ensureBuffer(allocator, flate_buf, std.compress.flate.max_window_len);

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
    const max_chunk: usize = @intCast(@min(object_len, repo_opts.extra.chunk_opts.max_size));
    const chunk_buffer = try allocator.alloc(u8, max_chunk);
    defer allocator.free(chunk_buffer);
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
                try ensureBuffer(allocator, &value_buffer, chunk_record_header_size + max_chunk);
                // after incompressible chunks, skip compression for up to 64 newly
                // written chunks before probing again; skipped chunks stay
                // uncompressed if shared later
                const try_compress = repo_opts.extra.compress_chunks and skip_remaining == 0;
                const record = try makeChunkRecord(try_compress, allocator, chunk, value_buffer, &flate_buf);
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
        try ensureBuffer(allocator, &value_buffer, inline_size_len + chunk_record_header_size + chunk.len);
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

// read the chunk record that starts at `position` into `cache` (growing it if
// needed), decompressing via `scratch` if necessary, and verify its size and
// checksum. returns the uncompressed chunk slice inside `cache.*` (so
// uncompressed chunks need no extra copy).
fn readRecord(
    comptime repo_opts: rp.RepoOpts(.xit),
    allocator: std.mem.Allocator,
    db: *rp.Repo(.xit, repo_opts).DB,
    position: u64,
    record_size: u32,
    chunk_size: usize,
    cache: *[]u8,
    scratch: *[]u8,
) ![]const u8 {
    const max_chunk_size = @max(repo_opts.extra.chunk_opts.max_size, 16 * 1024 * 1024);
    if (chunk_size > max_chunk_size) return error.WrongChunkSize;
    if (record_size < chunk_record_header_size) return error.WrongChunkSize;
    const payload_size: usize = record_size - chunk_record_header_size;
    // a record is only compressed when it is strictly smaller than the chunk,
    // so the payload can never exceed `chunk_size`.
    if (payload_size > chunk_size) return error.WrongChunkSize;

    try ensureBuffer(allocator, cache, record_size);
    var reader = db.core.reader();
    try reader.seekTo(position);
    try reader.interface.readSliceAll(cache.*[0..record_size]);
    const record = cache.*[0..record_size];

    const compress_kind = std.enums.fromInt(CompressKind, record[0]) orelse return error.InvalidEnumTag;
    const expected_checksum = std.mem.readInt(u32, record[@sizeOf(CompressKind)..chunk_record_header_size], .big);
    const payload = record[chunk_record_header_size..];

    switch (compress_kind) {
        .none => {
            if (payload.len != chunk_size) return error.WrongChunkSize;
            if (std.hash.Adler32.hash(payload) != expected_checksum) return error.WrongChunkChecksum;
            return payload;
        },
        .zlib => {
            // add 1 so streamRemaining can detect EOF after filling `chunk_size` bytes
            const needed = std.math.add(usize, chunk_size, 1) catch return error.WrongChunkSize;
            try ensureBuffer(allocator, scratch, needed);
            var payload_reader = std.Io.Reader.fixed(payload);
            // without a buffer of its own, the stream decompresses straight
            // into `scratch`, which holds the whole chunk and so all of its history
            var zlib_stream: std.compress.flate.Decompress = .init(&payload_reader, .zlib, &.{});
            var chunk_writer = std.Io.Writer.fixed(scratch.*[0..needed]);
            const size = try zlib_stream.reader.streamRemaining(&chunk_writer);
            if (size != chunk_size) return error.WrongChunkSize;
            if (std.hash.Adler32.hash(scratch.*[0..size]) != expected_checksum) return error.WrongChunkChecksum;
            std.mem.swap([]u8, cache, scratch);
            return cache.*[0..size];
        },
    }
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
        // the most recently loaded chunk and the object offset it starts at,
        // so reads within one chunk (the common case) are plain memcpys instead
        // of re-reading and re-decompressing it each time. both backing buffers
        // are allocated lazily and grown to fit whatever chunk size is on disk,
        // independent of the comptime chunk_opts.max_size.
        chunk_cache: []u8,
        scratch: []u8,
        cached_chunk: []const u8,
        cache_start: u64,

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
                .scratch = &.{},
                .cached_chunk = &.{},
                .cache_start = 0,
            };
        }

        pub fn deinit(self: *ChunkObjectReader(repo_opts), _: std.Io, allocator: std.mem.Allocator) void {
            if (self.chunk_info) |chunk_info| allocator.free(chunk_info);
            allocator.free(self.chunk_cache);
            allocator.free(self.scratch);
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
            if (self.position < self.cache_start or self.position >= self.cache_start + self.cached_chunk.len) {
                if (self.position >= self.header.size) return 0;

                self.cached_chunk = &.{};

                // an inline object is a single record covering the whole object
                if (self.inline_record) |location| {
                    const object_size = std.math.cast(usize, self.header.size) orelse return error.WrongChunkSize;
                    self.cached_chunk = try readRecord(repo_opts, self.allocator, self.db, location.position, location.size, object_size, &self.chunk_cache, &self.scratch);
                    self.cache_start = 0;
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
                    self.cached_chunk = try readRecord(repo_opts, self.allocator, self.db, entry.position + @sizeOf(u64), entry.size, chunk_size, &self.chunk_cache, &self.scratch);
                    self.cache_start = object_offset;
                }
                if (self.position < self.cache_start or self.position >= self.cache_start + self.cached_chunk.len) return error.WrongChunkSize;
            }

            // serve straight from the cache
            const off: usize = @intCast(self.position - self.cache_start);
            const avail = self.cached_chunk[off..];
            const read_size = @min(buf.len, avail.len);
            @memcpy(buf[0..read_size], avail[0..read_size]);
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
