//! the implementation of object storage, which splits objects into chunks so
//! identical regions are stored once. objects are found through maps in each
//! moment of .xit/db, and the chunks of larger objects live in segment files
//! in .xit/segments.
//!
//! object-id->content maps each object id to its content. the object kind name
//! is stored as the readable key and the size comes from the value, so the
//! git-style header is never stored: it is hashed when an object is written and
//! rebuilt when one is read.
//!
//! a chunk is stored as a record: a u8 compress kind, the 32-byte chunk hash,
//! then the payload, compressed with zlib when attempted and it saves more than
//! 1/16 of the chunk (multi-chunk objects back off compression after chunks
//! that don't). a chunk's hash is a keyed blake3. integers are big endian.
//!
//! an object that fits in a single chunk, including an empty one, is stored
//! inline: the value is a u32 object size followed by that chunk's record,
//! written with a format tag. such a chunk is never shared, because an object
//! with the same content is the same object, and a chunk ending at the end of a
//! file rarely matches another's.
//!
//! every other object's value is a blob of entries, one per chunk: its 32-byte
//! chunk hash, then the u64 offset in the object just past the chunk. an object
//! names its chunks rather than saying where they are, so a chunk's record can
//! be moved without touching the objects that use it. offsets are stored at the
//! end so the last one is the object's size, and so a binary search finds the
//! chunk covering a position. the blob has no format tag. xitdb records a tag's
//! presence in the slot, so a reader tells the two apart without reading
//! anything.
//!
//! a segment file holds records, each preceded by a u32 record size, since a
//! file doesn't know where a record ends the way a database value does. a
//! segment holds at most segment_max_size bytes, and a record that doesn't fit
//! starts the next one.
//!
//! a byte in a segment never changes once written, so a copy of a segment stays
//! valid as far as it goes. a writer appends at the end of the highest-numbered
//! segment, and what a failed transaction or a crash left stays there as dead
//! space between records, unread because the map holds exact locations. a
//! process finds that segment by listing .xit/segments once, then moves on
//! while a higher-numbered one exists, so the db holds no state about it and a
//! moment made from an older one, as undo makes, needs no care. segment numbers
//! are never reused, so the highest-numbered segment may only be deleted once
//! a higher one exists. chunk-hash->segment-offset maps the hash of a
//! chunk in a segment to the location of its record: a segment number in the
//! upper 32 bits and an offset in that segment's file in the lower 32. it is
//! how a reader finds a chunk and why an identical chunk is stored once, so an
//! entry must stay for as long as any object names its chunk. its key is as
//! many of the chunk hash's leading bytes as the repo's hashes are wide. a
//! moment made from an older one has the older map, so a chunk stored by a
//! moment it undid may be stored again.
//!
//! segment->record-bytes maps a segment number to the bytes of the records in
//! that segment that chunk-hash->segment-offset names, each counted with its
//! u32 size. a missing entry is zero. it changes in the same transaction as
//! the map it describes, so undo and failed transactions keep the two in step,
//! and a segment is treated as having dead space when its file is longer than
//! its count, whatever left it there. a count can fall short of the records
//! named, since gc zeroes a segment's count when it removes an entry there
//! rather than subtract from it. such a segment is rewritten, which sets the
//! count right. it is keyed by the segment number itself.
//!
//! a segment that gc has copied the named records out of can only be deleted
//! once the compacted db no longer refers to it and no other repo is open,
//! since one opened earlier may read through an older moment: every repo holds
//! .xit/reader-lock shared, and gc deletes only if it can take it exclusively.
//!
//! how objects are written: boundaries are chosen from the content, so an edit
//! only disturbs the chunks around it. a gear hash rolls over the bytes,
//! starting over with each chunk, and once a chunk has min_size bytes it is cut
//! after any byte that leaves the hash's top log2(avg_size) bits zero, or at
//! max_size. an object of 1 MiB or more gets larger sizes, the ones
//! HuggingFace's Xet uses, and since the gear table and hash key are its too,
//! both make the same chunks and hashes for such an object. each chunk's record
//! is appended to a segment unless its hash is already in the map. the
//! object id isn't known until the content ends, so the entries are held until
//! then. an object already in the map is left alone. a segment's data is synced
//! before the transaction referring to it can commit: at the end of
//! writeChunks, or once at the end of a bulk write that defers it.
//!
//! how objects are read: the kind and size come from the key and from either the
//! inline head or the last end offset, so reading a header touches no chunk. the
//! first read of content loads the entries, then the chunk covering the
//! position is looked up in the map and its record is read at once, since its
//! payload is never longer than the chunk, and decompressed into a one-chunk
//! cache, checking its size and that it is the chunk the entry names. later
//! reads within that chunk, the common case, read nothing.
//!
//! repos written before segments keep multi-chunk objects as a list, whose
//! first element is a blob of (u32 record size, u64 end offset) entries and
//! whose other elements are slots pointing at records in chunk-hash->record.
//! they are still read, and one written again is stored anew, since its new
//! chunks are already in segments. gc stores every live one anew, copying its
//! records into segments as they are (temporary old chunk layout support).

const std = @import("std");
const hash = @import("./hash.zig");
const rp = @import("./repo.zig");
const obj = @import("./object.zig");
const fs = @import("./fs.zig");

// reordering is a breaking change
const CompressKind = enum(u8) {
    none,
    zlib,
};

const ChunkSizes = struct {
    min_size: usize,
    avg_size: usize,
    max_size: usize,
};

// an object of at least large_object_size gets the large sizes, which are the
// ones HuggingFace's Xet uses, so both make the same chunks. changing either
// set changes every chunk boundary of the objects it applies to.
const small_chunk_sizes = ChunkSizes{ .min_size = 4096, .avg_size = 16384, .max_size = 65535 };
const large_chunk_sizes = ChunkSizes{ .min_size = 8192, .avg_size = 65536, .max_size = 131072 };
const large_object_size = 1024 * 1024;

// the gear hash table HuggingFace's Xet uses, which is DEFAULT_TABLE in
// https://github.com/srijs/rust-gearhash. it isn't derived from anything, and
// must match exactly.
const gear_table = [256]u64{
    0xb088d3a9e840f559, 0x5652c7f739ed20d6, 0x45b28969898972ab, 0x6b0a89d5b68ec777,
    0x368f573e8b7a31b7, 0x1dc636dce936d94b, 0x207a4c4e5554d5b6, 0xa474b34628239acb,
    0x3b06a83e1ca3b912, 0x90e78d6c2f02baf7, 0xe1c92df7150d9a8a, 0x8e95053a1086d3ad,
    0x5a2ef4f1b83a0722, 0xa50fac949f807fae, 0x0e7303eb80d8d681, 0x99b07edc1570ad0f,
    0x689d2fb555fd3076, 0x00005082119ea468, 0xc4b08306a88fcc28, 0x3eb0678af6374afd,
    0xf19f87ab86ad7436, 0xf2129fbfbe6bc736, 0x481149575c98a4ed, 0x0000010695477bc5,
    0x1fba37801a9ceacc, 0x3bf06fd663a49b6d, 0x99687e9782e3874b, 0x79a10673aa50d8e3,
    0xe4accf9e6211f420, 0x2520e71f87579071, 0x2bd5d3fd781a8a9b, 0x00de4dcddd11c873,
    0xeaa9311c5a87392f, 0xdb748eb617bc40ff, 0xaf579a8df620bf6f, 0x86a6e5da1b09c2b1,
    0xcc2fc30ac322a12e, 0x355e2afec1f74267, 0x2d99c8f4c021a47b, 0xbade4b4a9404cfc3,
    0xf7b518721d707d69, 0x3286b6587bf32c20, 0x0000b68886af270c, 0xa115d6e4db8a9079,
    0x484f7e9c97b2e199, 0xccca7bb75713e301, 0xbf2584a62bb0f160, 0xade7e813625dbcc8,
    0x000070940d87955a, 0x8ae69108139e626f, 0xbd776ad72fde38a2, 0xfb6b001fc2fcc0cf,
    0xc7a474b8e67bc427, 0xbaf6f11610eb5d58, 0x09cb1f5b6de770d1, 0xb0b219e6977d4c47,
    0x00ccbc386ea7ad4a, 0xcc849d0adf973f01, 0x73a3ef7d016af770, 0xc807d2d386bdbdfe,
    0x7f2ac9966c791730, 0xd037a86bc6c504da, 0xf3f17c661eaa609d, 0xaca626b04daae687,
    0x755a99374f4a5b07, 0x90837ee65b2caede, 0x6ee8ad93fd560785, 0x0000d9e11053edd8,
    0x9e063bb2d21cdbd7, 0x07ab77f12a01d2b2, 0xec550255e6641b44, 0x78fb94a8449c14c6,
    0xc7510e1bc6c0f5f5, 0x0000320b36e4cae3, 0x827c33262c8b1a2d, 0x14675f0b48ea4144,
    0x267bd3a6498deceb, 0xf1916ff982f5035e, 0x86221b7ff434fb88, 0x9dbecee7386f49d8,
    0xea58f8cac80f8f4a, 0x008d198692fc64d8, 0x6d38704fbabf9a36, 0xe032cb07d1e7be4c,
    0x228d21f6ad450890, 0x635cb1bfc02589a5, 0x4620a1739ca2ce71, 0xa7e7dfe3aae5fb58,
    0x0c10ca932b3c0deb, 0x2727fee884afed7b, 0xa2df1c6df9e2ab1f, 0x4dcdd1ac0774f523,
    0x000070ffad33e24e, 0xa2ace87bc5977816, 0x9892275ab4286049, 0xc2861181ddf18959,
    0xbb9972a042483e19, 0xef70cd3766513078, 0x00000513abfc9864, 0xc058b61858c94083,
    0x09e850859725e0de, 0x9197fb3bf83e7d94, 0x7e1e626d12b64bce, 0x520c54507f7b57d1,
    0xbee1797174e22416, 0x6fd9ac3222e95587, 0x0023957c9adfbf3e, 0xa01c7d7e234bbe15,
    0xaba2c758b8a38cbb, 0x0d1fa0ceec3e2b30, 0x0bb6a58b7e60b991, 0x4333dd5b9fa26635,
    0xc2fd3b7d4001c1a3, 0xfb41802454731127, 0x65a56185a50d18cb, 0xf67a02bd8784b54f,
    0x696f11dd67e65063, 0x00002022fca814ab, 0x8cd6be912db9d852, 0x695189b6e9ae8a57,
    0xee9453b50ada0c28, 0xd8fc5ea91a78845e, 0xab86bf191a4aa767, 0x0000c6b5c86415e5,
    0x267310178e08a22e, 0xed2d101b078bca25, 0x3b41ed84b226a8fb, 0x13e622120f28dc06,
    0xa315f5ebfb706d26, 0x8816c34e3301bace, 0xe9395b9cbb71fdae, 0x002ce9202e721648,
    0x4283db1d2bb3c91c, 0xd77d461ad2b1a6a5, 0xe2ec17e46eeb866b, 0xb8e0be4039fbc47c,
    0xdea160c4d5299d04, 0x7eec86c8d28c3634, 0x2119ad129f98a399, 0xa6ccf46b61a283ef,
    0x2c52cedef658c617, 0x2db4871169acdd83, 0x0000f0d6f39ecbe9, 0x3dd5d8c98d2f9489,
    0x8a1872a22b01f584, 0xf282a4c40e7b3cf2, 0x8020ec2ccb1ba196, 0x6693b6e09e59e313,
    0x0000ce19cc7c83eb, 0x20cb5735f6479c3b, 0x762ebf3759d75a5b, 0x207bfe823d693975,
    0xd77dc112339cd9d5, 0x9ba7834284627d03, 0x217dc513e95f51e9, 0xb27b1a29fc5e7816,
    0x00d5cd9831bb662d, 0x71e39b806d75734c, 0x7e572af006fb1a23, 0xa2734f2f6ae91f85,
    0xbf82c6b5022cddf2, 0x5c3beac60761a0de, 0xcdc893bb47416998, 0x6d1085615c187e01,
    0x77f8ae30ac277c5d, 0x917c6b81122a2c91, 0x5b75b699add16967, 0x0000cf6ae79a069b,
    0xf3c40afa60de1104, 0x2063127aa59167c3, 0x621de62269d1894d, 0xd188ac1de62b4726,
    0x107036e2154b673c, 0x0000b85f28553a1d, 0xf2ef4e4c18236f3d, 0xd9d6de6611b9f602,
    0xa1fc7955fb47911c, 0xeb85fd032f298dbd, 0xbe27502fb3befae1, 0xe3034251c4cd661e,
    0x441364d354071836, 0x0082b36c75f2983e, 0xb145910316fa66f0, 0x021c069c9847caf7,
    0x2910dfc75a4b5221, 0x735b353e1c57a8b5, 0xce44312ce98ed96c, 0xbc942e4506bdfa65,
    0xf05086a71257941b, 0xfec3b215d351cead, 0x00ae1055e0144202, 0xf54b40846f42e454,
    0x00007fd9c8bcbcc8, 0xbfbd9ef317de9bfe, 0xa804302ff2854e12, 0x39ce4957a5e5d8d4,
    0xffb9e2a45637ba84, 0x55b9ad1d9ea0818b, 0x00008acbf319178a, 0x48e2bfc8d0fbfb38,
    0x8be39841e848b5e8, 0x0e2712160696a08b, 0xd51096e84b44242a, 0x1101ba176792e13a,
    0xc22e770f4531689d, 0x1689eff272bbc56c, 0x00a92a197f5650ec, 0xbc765990bda1784e,
    0xc61441e392fcb8ae, 0x07e13a2ced31e4a0, 0x92cbe984234e9d4d, 0x8f4ff572bb7d8ac5,
    0x0b9670c00b963bd0, 0x62955a581a03eb01, 0x645f83e5ea000254, 0x41fce516cd88f299,
    0xbbda9748da7a98cf, 0x0000aab2fe4845fa, 0x19761b069bf56555, 0x8b8f5e8343b6ad56,
    0x3e5d1cfd144821d9, 0xec5c1e2ca2b0cd8f, 0xfaf7e0fea7fbb57f, 0x000000d3ba12961b,
    0xda3f90178401b18e, 0x70ff906de33a5feb, 0x0527d5a7c06970e7, 0x22d8e773607c13e9,
    0xc9ab70df643c3bac, 0xeda4c6dc8abe12e3, 0xecef1f410033e78a, 0x0024c2b274ac72cb,
    0x06740d954fa900b4, 0x1d7a299b323d6304, 0xb3c37cb298cbead5, 0xc986e3c76178739b,
    0x9fabea364b46f58a, 0x6da214c5af85cc56, 0x17a43ed8b7a38f84, 0x6eccec511d9adbeb,
    0xf9cab30913335afb, 0x4a5e60c5f415eed2, 0x00006967503672b4, 0x9da51d121454bb87,
    0x84321e13b9bbc816, 0xfb3d6fb6ab2fdd8d, 0x60305eed8e160a8d, 0xcbbf4b14e9946ce8,
    0x00004f63381b10c3, 0x07d5b7816fcc4e10, 0xe5a536726a6a8155, 0x57afb23447a07fdd,
    0x18f346f7abc9d394, 0x636dc655d61ad33d, 0xcc8bab4939f7f3f6, 0x63c7a906c1dd187b,
};

// a changed entry only shows in the tests below if it moves a cut, so this pins
// them all: with an odd multiplier, changing any entry changes the sum.
comptime {
    var sum: u64 = 0;
    for (gear_table) |entry| sum = sum *% 31 +% entry;
    if (sum != 0x36654c9e6ed67622) @compileError("gear_table has changed");
}

const Chunker = struct {
    remaining: u64,
    sizes: ChunkSizes,

    pub fn init(total_size: u64) Chunker {
        return .{
            .remaining = total_size,
            .sizes = if (total_size >= large_object_size) large_chunk_sizes else small_chunk_sizes,
        };
    }

    pub fn next(self: *Chunker, reader: *std.Io.Reader, buffer: []u8) !?[]const u8 {
        if (self.remaining == 0) {
            return null;
        } else {
            const chunk = try self.read(reader, buffer);
            self.remaining -= chunk.len;
            return chunk;
        }
    }

    fn read(self: Chunker, reader: *std.Io.Reader, buffer: []u8) ![]const u8 {
        const sizes = self.sizes;
        const remaining: usize = @intCast(@min(self.remaining, sizes.max_size));
        if (remaining <= sizes.min_size) {
            try reader.readSliceAll(buffer[0..remaining]);
            return buffer[0..remaining];
        }

        // the first cut test comes after min_size bytes, so the bytes before
        // it are read at once. a byte leaves the hash after 64 more, so only
        // the last 64 need hashing.
        var index = sizes.min_size - 1;
        try reader.readSliceAll(buffer[0..index]);
        var h: u64 = 0;
        for (buffer[sizes.min_size -| 64..index]) |byte| h = (h << 1) +% gear_table[byte];

        // the top log2(avg_size) bits, so a cut is likely once per avg_size bytes
        const mask = ~(@as(u64, std.math.maxInt(u64)) >> std.math.log2_int(usize, sizes.avg_size));

        // scan the reader's buffered bytes a slice at a time
        while (index < remaining) {
            const available = try reader.peekGreedy(1);
            const limit = @min(available.len, remaining - index);
            for (available[0..limit], 1..) |byte, tossed| {
                buffer[index] = byte;
                h = (h << 1) +% gear_table[byte];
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

// the chunk hash of HuggingFace's Xet: blake3 keyed with its DATA_KEY
fn chunkHash(chunk: []const u8) [std.crypto.hash.Blake3.digest_length]u8 {
    const data_key = [32]u8{ 102, 151, 245, 119, 91, 149, 80, 222, 49, 53, 203, 172, 165, 151, 24, 28, 157, 228, 33, 16, 155, 235, 43, 88, 180, 208, 176, 75, 147, 173, 242, 41 };
    var out: [std.crypto.hash.Blake3.digest_length]u8 = undefined;
    std.crypto.hash.Blake3.hash(chunk, &out, .{ .key = data_key });
    return out;
}

test "chunker all zeros" {
    const zero_buffer: [small_chunk_sizes.max_size * 3]u8 = @splat(0);
    var reader = std.Io.Reader.fixed(&zero_buffer);
    var iter = Chunker.init(zero_buffer.len);
    var chunk_buffer: [small_chunk_sizes.max_size]u8 = @splat(0);
    while (try iter.next(&reader, &chunk_buffer)) |chunk| {
        try std.testing.expectEqual(small_chunk_sizes.max_size, chunk.len);
    }
}

// 512 KiB of generated bytes make 22 chunks. the hash of their chunk hashes is
// pinned, because cutting small objects differently would stop them sharing
// chunks with those already stored.
test "small object chunks are unchanged" {
    try std.testing.expectEqualStrings("a001cea82396490164b0519212cdec3d9317dc9188c24a383c06b4bd67313fed", &std.fmt.bytesToHex(try hashGeneratedChunks(512 * 1024), .lower));
}

// 2 MiB of generated bytes make 37 chunks, two of them the largest size. the
// hash of their chunk hashes must be the one given by an implementation that
// reproduced the reference chunk list of HuggingFace's Xet (dataset
// xet-team/xet-spec-reference-files on huggingface.co).
test "large object chunks match HuggingFace's Xet" {
    try std.testing.expectEqualStrings("95d1e906e2fb7a2a31eb401311141dc35190c10bc77bfa549b2344b8778ba0e9", &std.fmt.bytesToHex(try hashGeneratedChunks(2 * 1024 * 1024), .lower));
}

// chunks `size` bytes from a xorshift generator and hashes the chunk hashes
// together
fn hashGeneratedChunks(size: usize) ![std.crypto.hash.Blake3.digest_length]u8 {
    const data = try std.testing.allocator.alloc(u8, size);
    defer std.testing.allocator.free(data);
    var x: u64 = 1;
    for (data) |*byte| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        byte.* = @truncate(x);
    }

    var reader = std.Io.Reader.fixed(data);
    var iter = Chunker.init(data.len);
    var chunk_buffer: [large_chunk_sizes.max_size]u8 = undefined;
    var hasher = std.crypto.hash.Blake3.init(.{});
    while (try iter.next(&reader, &chunk_buffer)) |chunk| hasher.update(&chunkHash(chunk));
    var hash_of_hashes: [std.crypto.hash.Blake3.digest_length]u8 = undefined;
    hasher.final(&hash_of_hashes);
    return hash_of_hashes;
}

// the fixed-size header at the start of every chunk record:
// the compress kind and the chunk hash
const chunk_record_header_size = @sizeOf(CompressKind) + std.crypto.hash.Blake3.digest_length;

// an object that fits in one chunk is stored as its own value: its size, then
// the chunk record. the value carries a format tag, which xitdb records in the
// slot, so it can be told apart from segment entries without reading anything.
const inline_format_tag = "in".*;
const inline_size_len = @sizeOf(u32);

const ChunkLocation = struct {
    position: u64,
    size: u32,
};

// a multi-chunk object's entry for one chunk: its chunk hash and its end
// offset in the object
const segment_entry_size = std.crypto.hash.Blake3.digest_length + @sizeOf(u64);

// the size in front of each record in a segment file
const record_size_len = @sizeOf(u32);

// the most a segment file holds. a location's offset has 32 bits, so it must
// stay under 4 GiB.
const segment_max_size = 64 * 1024 * 1024;

// open segment files, kept in the repo's core so that reading or writing many
// chunks reuses a few handles instead of opening a file per chunk or object
pub const SegmentFiles = struct {
    // most recently used first, so the last handle is the one replaced
    handles: [16]?Handle = @splat(null),
    // the segment appended to since it was last synced
    unsynced: ?u32 = null,
    // while above zero, writeChunks leaves syncing to the bulk writer that raised it
    sync_deferrals: u32 = 0,
    // the highest segment number known to exist, listed from the directory when
    // first needed. it can be behind the directory, since another process may
    // have started a segment, but never ahead of it, since segment numbers are
    // never reused, no other repo's gc deletes while this one is open, and
    // this one's gc only deletes segments below the one it sets this to.
    highest: ?u32 = null,
    // the bytes that may still be appended, set by a host that limits the
    // repo's size, since it can only check the size between objects
    append_limit: ?u64 = null,

    const Handle = struct {
        number: u32,
        file: std.Io.File,
    };

    pub fn deinit(self: *SegmentFiles, io: std.Io) void {
        for (self.handles) |handle_maybe| if (handle_maybe) |handle| handle.file.close(io);
    }
};

// the open handle of a segment file, opening it if needed, and creating it
// when `create` is set
pub fn segmentFile(segments: *SegmentFiles, io: std.Io, repo_dir: std.Io.Dir, number: u32, create: bool) !std.Io.File {
    for (segments.handles, 0..) |handle_maybe, index| {
        const handle = handle_maybe orelse break;
        if (handle.number != number) continue;
        std.mem.rotate(?SegmentFiles.Handle, segments.handles[0 .. index + 1], index);
        return handle.file;
    }

    var path_buffer: [32]u8 = undefined;
    const path = try std.mem.print(&path_buffer, "segments/{d}", .{number});
    const file = repo_dir.openFile(io, path, .{ .mode = .read_write }) catch |err| switch (err) {
        error.FileNotFound => if (create) new: {
            try repo_dir.createDirPath(io, "segments");
            const new_file = try repo_dir.createFile(io, path, .{ .read = true, .truncate = false });
            errdefer new_file.close(io);
            // the file's name must be durable too before anything refers to it
            var segments_dir = try repo_dir.openDir(io, "segments", .{});
            defer segments_dir.close(io);
            try fs.syncDir(io, segments_dir);
            try fs.syncDir(io, repo_dir);
            break :new new_file;
        } else return err,
        else => |e| return e,
    };
    errdefer file.close(io);

    const last = segments.handles.len - 1;
    if (segments.handles[last]) |handle| {
        if (segments.unsynced) |unsynced| if (unsynced == handle.number) try syncSegment(segments, io);
        handle.file.close(io);
    }
    std.mem.copyBackwards(?SegmentFiles.Handle, segments.handles[1..], segments.handles[0..last]);
    segments.handles[0] = .{ .number = number, .file = file };
    return file;
}

// sync the segment appended to since it was last synced, if any. a bulk writer
// that raised `sync_deferrals` calls this before its transaction can commit.
pub fn syncSegment(segments: *SegmentFiles, io: std.Io) !void {
    const number = segments.unsynced orelse return;
    for (segments.handles) |handle_maybe| {
        const handle = handle_maybe orelse break;
        if (handle.number != number) continue;
        try handle.file.sync(io);
        segments.unsynced = null;
        return;
    }
    // a handle is synced before it is replaced, so the unsynced segment is always open
    unreachable;
}

// the segment records are appended to, the end of its file, and the bytes
// appended to it that its count doesn't include yet
pub const Tail = struct {
    number: u32,
    end: u64,
    uncounted: u64 = 0,
};

// append `record`, which starts with its size, at the tail, and return its
// location. a null tail is found first. the bytes appended are counted when
// the next segment is started, so the caller counts the tail's with
// addRecordBytes at the end.
pub fn appendRecord(
    comptime repo_opts: rp.RepoOpts(.xit),
    state: rp.Repo(.xit, repo_opts).State(.read_write),
    io: std.Io,
    allocator: std.mem.Allocator,
    tail_maybe: *?Tail,
    record: []const u8,
) !u64 {
    const segments = &state.core.segment_files;
    const repo_dir = state.core.repo_dir;
    if (segments.append_limit) |*left| {
        if (record.len > left.*) return error.RepoTooLarge;
        left.* -= record.len;
    }
    var tail = tail_maybe.* orelse found: {
        var number = segments.highest orelse listed: {
            const list = try listSegments(io, allocator, repo_dir);
            defer allocator.free(list);
            break :listed if (list.len == 0) 0 else list[list.len - 1].number;
        };
        while (segmentFile(segments, io, repo_dir, try std.math.add(u32, number, 1), false)) |_| number += 1 else |err| if (err != error.FileNotFound) return err;
        break :found Tail{ .number = number, .end = try (try segmentFile(segments, io, repo_dir, number, true)).length(io) };
    };

    // a record that doesn't fit starts the next segment, and the full one is synced
    if (tail.end + record.len > segment_max_size) {
        try syncSegment(segments, io);
        if (tail.uncounted > 0) try addRecordBytes(repo_opts, state, tail.number, tail.uncounted);
        tail = .{ .number = try std.math.add(u32, tail.number, 1), .end = 0 };
    }

    const file = try segmentFile(segments, io, repo_dir, tail.number, true);
    segments.highest = tail.number;
    try file.writePositionalAll(io, record, tail.end);
    segments.unsynced = tail.number;
    tail_maybe.* = .{ .number = tail.number, .end = tail.end + record.len, .uncounted = tail.uncounted + record.len };
    return @as(u64, tail.number) << 32 | tail.end;
}

// add `bytes` to a segment's count of named record bytes. a count that falls
// short only makes the segment look like it has dead space, and rewriting it
// sets the count right.
pub fn addRecordBytes(comptime repo_opts: rp.RepoOpts(.xit), state: rp.Repo(.xit, repo_opts).State(.read_write), number: u32, bytes: u64) !void {
    const counts = try rp.Repo(.xit, repo_opts).DB.HashMap(.read_write).init(try state.extra.moment.putCursor(hash.hashInt(repo_opts.hash, "segment->record-bytes")));
    const count = if (try counts.getCursor(number)) |cursor| try cursor.readUint() else 0;
    try counts.put(number, .{ .uint = try std.math.add(u64, count, bytes) });
}

// compress `chunk` into `buffer` when asked to and that saves more than 1/16
// of it, or else copy it there. returns how it is stored and its stored size.
fn compressChunk(
    compress: bool,
    allocator: std.mem.Allocator,
    chunk: []const u8,
    buffer: []u8,
    flate_buf: *[]u8,
) !struct { CompressKind, usize } {
    const len_maybe = compress: {
        // tiny chunks are skipped, both because they can't shrink and because
        // the compressor requires an output buffer larger than 8 bytes.
        if (!compress or chunk.len <= 8) break :compress null;
        // allocated on first use, since objects that already exist are never compressed
        if (flate_buf.len == 0) flate_buf.* = try allocator.alloc(u8, std.compress.flate.max_window_len);

        var payload_writer = std.Io.Writer.fixed(buffer[0..chunk.len]);
        var zlib_stream = std.compress.flate.Compress.init(&payload_writer, flate_buf.*, .zlib, .default) catch break :compress null;
        zlib_stream.writer.writeAll(chunk) catch break :compress null;
        zlib_stream.finish() catch break :compress null;
        if (payload_writer.end >= chunk.len - chunk.len / 16) break :compress null;

        break :compress payload_writer.end;
    };

    if (len_maybe) |len| return .{ .zlib, len };
    @memcpy(buffer[0..chunk.len], chunk);
    return .{ .none, chunk.len };
}

pub fn writeChunks(
    comptime repo_opts: rp.RepoOpts(.xit),
    state: rp.Repo(.xit, repo_opts).State(.read_write),
    io: std.Io,
    allocator: std.mem.Allocator,
    hashed: anytype,
    object_len: u64,
    object_kind_name: []const u8,
    object_hash_bytes: *[hash.byteLen(repo_opts.hash)]u8,
) !void {
    const DB = rp.Repo(.xit, repo_opts).DB;
    const segments = &state.core.segment_files;

    // heap-allocated scratch space sized to at most the object length so large
    // chunk sizes don't bloat the stack and small objects allocate very little.
    // the value buffer leaves room for the u32 in front of a record, an inline
    // object's size or a segment record's size, and it and the compressor's
    // window are only allocated once a chunk is stored.
    const max_chunk: usize = @intCast(@min(object_len, large_chunk_sizes.max_size));
    const chunk_buffer = try allocator.alloc(u8, max_chunk);
    defer allocator.free(chunk_buffer);
    const value_len = @sizeOf(u32) + chunk_record_header_size + max_chunk;
    var value_buffer: []u8 = &.{};
    defer allocator.free(value_buffer);
    var flate_buf: []u8 = &.{};
    defer allocator.free(flate_buf);

    var iter = Chunker.init(object_len);
    var chunk_maybe = try iter.next(&hashed.reader, chunk_buffer);

    // when the first chunk is also the last, or there is none, the object is
    // stored inline. its record is built after the existence check below,
    // since building it compresses the chunk.
    const inline_chunk_maybe: ?[]const u8 = if (chunk_maybe) |chunk|
        (if (iter.remaining == 0) chunk else null)
    else
        "";

    // the oid isn't known until the end, so the entries are kept until then
    var entries = std.Io.Writer.Allocating.init(allocator);
    defer entries.deinit();

    // otherwise its chunks are appended to segments as part of the repo transaction
    if (inline_chunk_maybe == null) {
        const index_map = try DB.CountedHashMap(.read_write).init(try state.extra.moment.putCursor(hash.hashInt(repo_opts.hash, "chunk-hash->segment-offset")));

        // found when the first new chunk is
        var tail_maybe: ?Tail = null;

        var end_offset: u64 = 0;
        var skip_limit: u32 = 0;
        var skip_remaining: u32 = 0;
        while (chunk_maybe) |chunk| : (chunk_maybe = try iter.next(&hashed.reader, chunk_buffer)) {
            // the map key is as much of the chunk hash as the repo's hashes are wide
            const chunk_hash = chunkHash(chunk);
            const chunk_hash_int = hash.bytesToInt(repo_opts.hash, chunk_hash[0..comptime hash.byteLen(repo_opts.hash)]);

            // append the chunk's record unless it is already stored
            if (try index_map.getCursor(chunk_hash_int) == null) {
                if (value_buffer.len == 0) value_buffer = try allocator.alloc(u8, value_len);
                // after incompressible chunks, skip compression for up to 64 newly
                // written chunks before probing again; skipped chunks stay
                // uncompressed if shared later
                const try_compress = repo_opts.extra.compress_chunks and skip_remaining == 0;
                const kind, const payload_len = try compressChunk(try_compress, allocator, chunk, value_buffer[record_size_len + chunk_record_header_size ..], &flate_buf);
                if (skip_remaining > 0) {
                    skip_remaining -= 1;
                } else if (try_compress and chunk.len > 8) {
                    if (kind == .zlib) {
                        skip_limit = 0;
                    } else {
                        skip_limit = if (skip_limit == 0) 1 else @min(skip_limit * 2, 64);
                        skip_remaining = skip_limit;
                    }
                }
                const record_len = chunk_record_header_size + payload_len;
                std.mem.writeInt(u32, value_buffer[0..record_size_len], @intCast(record_len), .big);
                value_buffer[record_size_len] = @backingInt(kind);
                @memcpy(value_buffer[record_size_len + @sizeOf(CompressKind) ..][0..chunk_hash.len], &chunk_hash);
                const record = value_buffer[0 .. record_size_len + record_len];
                try index_map.put(chunk_hash_int, .{ .uint = try appendRecord(repo_opts, state, io, allocator, &tail_maybe, record) });
            }

            end_offset += chunk.len;
            try entries.writer.writeAll(&chunk_hash);
            try entries.writer.writeInt(u64, end_offset, .big);
        }
        if (tail_maybe) |tail| try addRecordBytes(repo_opts, state, tail.number, tail.uncounted);

        // not only when this call appended, so chunks that a failed bulk
        // write left unsynced can't be committed that way
        if (segments.sync_deferrals == 0) try syncSegment(segments, io);
    }

    hashed.hasher.final(object_hash_bytes);
    const object_hash = hash.bytesToInt(repo_opts.hash, object_hash_bytes);

    // an object that already exists has its content stored. every commit
    // writes all of its trees, so rewriting them would grow the database each time.
    if (try state.extra.moment.getCursor(hash.hashInt(repo_opts.hash, "object-id->content"))) |existing_cursor| {
        const existing = try DB.CountedHashMap(.read_only).init(existing_cursor);
        // temporary old chunk layout support: an old object is replaced, since
        // the chunks just stored must be named or gc would never find them dead
        if (try existing.getCursor(object_hash)) |cursor| if ((try cursor.slot()).tag != .array_list) return;
    }

    const object_map_cursor = try state.extra.moment.putCursor(hash.hashInt(repo_opts.hash, "object-id->content"));
    const object_map = try DB.CountedHashMap(.read_write).init(object_map_cursor);
    try object_map.putKey(object_hash, .{ .bytes = object_kind_name });

    if (inline_chunk_maybe) |chunk| {
        value_buffer = try allocator.alloc(u8, value_len);
        const record_start = inline_size_len + chunk_record_header_size;
        const kind, const payload_len = try compressChunk(repo_opts.extra.compress_chunks, allocator, chunk, value_buffer[record_start..], &flate_buf);
        std.mem.writeInt(u32, value_buffer[0..inline_size_len], @intCast(object_len), .big);
        value_buffer[inline_size_len] = @backingInt(kind);
        @memcpy(value_buffer[inline_size_len + @sizeOf(CompressKind) .. record_start], &chunkHash(chunk));
        try object_map.put(object_hash, .{ .bytes_object = .{ .value = value_buffer[0 .. record_start + payload_len], .format_tag = inline_format_tag } });
        return;
    }

    try object_map.put(object_hash, .{ .bytes = entries.written() });
}

// temporary old chunk layout support: store an object in the old layout in
// the current one. its records are copied as they are, since each holds its
// chunk hash, so nothing is decoded and its content can't change.
pub fn convertOldObject(
    comptime repo_opts: rp.RepoOpts(.xit),
    state: rp.Repo(.xit, repo_opts).State(.read_write),
    io: std.Io,
    allocator: std.mem.Allocator,
    objects: rp.Repo(.xit, repo_opts).DB.CountedHashMap(.read_write),
    object_hash: hash.HashInt(repo_opts.hash),
    content_cursor: rp.Repo(.xit, repo_opts).DB.Cursor(.read_only),
) !void {
    const DB = rp.Repo(.xit, repo_opts).DB;
    if ((try content_cursor.slot()).tag != .array_list) return;
    const list = try DB.ArrayList(.read_only).init(content_cursor);
    const old_entries = try ((try list.getCursor(0)) orelse return error.WrongChunkInfoSize).readBytesAlloc(allocator, null);
    defer allocator.free(old_entries);
    // a slot missing for an entry would silently shorten the object
    if (old_entries.len % stored_entry_size != 0 or old_entries.len / stored_entry_size + 1 != try list.count()) return error.WrongChunkInfoSize;

    // the empty object is inline: zeroes make its size and an uncompressed record
    if (old_entries.len == 0) {
        var value: [inline_size_len + chunk_record_header_size]u8 = @splat(0);
        @memcpy(value[inline_size_len + @sizeOf(CompressKind) ..], &chunkHash(""));
        return try objects.put(object_hash, .{ .bytes_object = .{ .value = &value, .format_tag = inline_format_tag } });
    }

    const index_map = try DB.CountedHashMap(.read_write).init(try state.extra.moment.putCursor(hash.hashInt(repo_opts.hash, "chunk-hash->segment-offset")));
    const buffer = try allocator.create([max_record_len]u8);
    defer allocator.destroy(buffer);
    var entries = std.Io.Writer.Allocating.init(allocator);
    defer entries.deinit();
    var tail_maybe: ?Tail = null;
    var old_reader = std.Io.Reader.fixed(old_entries);
    var records = try list.iteratorFrom(1);
    while (try records.next()) |record_cursor| {
        const record = try record_cursor.readBytes(buffer[record_size_len..]);
        if (record.len < chunk_record_header_size or record.len != try old_reader.takeInt(u32, .big)) return error.WrongChunkSize;
        const chunk_hash = record[@sizeOf(CompressKind)..chunk_record_header_size];
        const chunk_hash_int = hash.bytesToInt(repo_opts.hash, chunk_hash[0..comptime hash.byteLen(repo_opts.hash)]);
        if (try index_map.getCursor(chunk_hash_int) == null) {
            std.mem.writeInt(u32, buffer[0..record_size_len], @intCast(record.len), .big);
            try index_map.put(chunk_hash_int, .{ .uint = try appendRecord(repo_opts, state, io, allocator, &tail_maybe, buffer[0 .. record_size_len + record.len]) });
        }
        try entries.writer.writeAll(chunk_hash);
        try entries.writer.writeInt(u64, try old_reader.takeInt(u64, .big), .big);
    }
    if (tail_maybe) |tail| try addRecordBytes(repo_opts, state, tail.number, tail.uncounted);
    try objects.put(object_hash, .{ .bytes = entries.written() });
}

// put the map key of each chunk in segments that an object's content names
// into `set`, or remove it from `set`. only a multi-chunk object names any,
// and its entries are read a few at a time, since a huge object has many.
pub fn updateChunkKeys(
    comptime repo_opts: rp.RepoOpts(.xit),
    content_cursor: rp.Repo(.xit, repo_opts).DB.Cursor(.read_only),
    set: anytype,
    comptime change: enum { put, remove },
) !void {
    const slot = try content_cursor.slot();
    if (slot.tag != .bytes or slot.full) return;
    var cursor = content_cursor;
    var buffer: [segment_entry_size * 64]u8 = undefined;
    var reader = try cursor.reader(&buffer);
    if (reader.size % segment_entry_size != 0) return error.WrongChunkInfoSize;
    while (reader.logicalPos() < reader.size) {
        const entry = try reader.interface.takeArray(segment_entry_size);
        const key = hash.bytesToInt(repo_opts.hash, entry[0..comptime hash.byteLen(repo_opts.hash)]);
        switch (change) {
            .put => try set.put(key, .{ .uint = 1 }),
            .remove => _ = try set.remove(key),
        }
    }
}

// a segment file's number and size
pub const Segment = struct {
    number: u32,
    size: u64,
};

// the segment files in number order. there is one per segment_max_size bytes
// stored, so they are few enough to hold. a name with a leading zero is
// skipped, since it isn't the file its number names.
pub fn listSegments(io: std.Io, allocator: std.mem.Allocator, repo_dir: std.Io.Dir) ![]Segment {
    var segments_dir = repo_dir.openDir(io, "segments", .{ .iterate = true }) catch |err| switch (err) {
        error.FileNotFound => return &.{},
        else => |e| return e,
    };
    defer segments_dir.close(io);
    var list: std.ArrayList(Segment) = .empty;
    errdefer list.deinit(allocator);
    var listing = segments_dir.iterate();
    while (try listing.next(io)) |entry| {
        if (std.mem.findNone(u8, entry.name, "0123456789") != null or (entry.name.len > 1 and entry.name[0] == '0')) continue;
        const number = std.fmt.parseInt(u32, entry.name, 10) catch continue;
        try list.append(allocator, .{ .number = number, .size = (try segments_dir.statFile(io, entry.name, .{})).size });
    }
    std.mem.sortUnstable(Segment, list.items, {}, struct {
        fn lessThan(_: void, a: Segment, b: Segment) bool {
            return a.number < b.number;
        }
    }.lessThan);
    return try list.toOwnedSlice(allocator);
}

// the total size of the segment files
pub fn segmentsSize(io: std.Io, allocator: std.mem.Allocator, repo_dir: std.Io.Dir) !u64 {
    const list = try listSegments(io, allocator, repo_dir);
    defer allocator.free(list);
    var total: u64 = 0;
    for (list) |segment| total += segment.size;
    return total;
}

// the longest a record in a segment can be, its size included
pub const max_record_len = record_size_len + chunk_record_header_size + large_chunk_sizes.max_size;

// the length of the record at `location`, its size included
pub fn segmentRecordLength(segments: *SegmentFiles, io: std.Io, repo_dir: std.Io.Dir, location: u64) !u64 {
    const file = try segmentFile(segments, io, repo_dir, @intCast(location >> 32), false);
    var size: [record_size_len]u8 = undefined;
    if (try file.readPositionalAll(io, &size, location & std.math.maxInt(u32)) != size.len) return error.WrongChunkSize;
    const record_len = record_size_len + @as(u64, std.mem.readInt(u32, &size, .big));
    if (record_len < record_size_len + chunk_record_header_size or record_len > max_record_len) return error.WrongChunkSize;
    return record_len;
}

// read the record at `location`, its size included, into `buffer`, and
// return it with the map key of the chunk hash it holds
pub fn readSegmentRecord(
    comptime repo_opts: rp.RepoOpts(.xit),
    segments: *SegmentFiles,
    io: std.Io,
    repo_dir: std.Io.Dir,
    location: u64,
    buffer: *[max_record_len]u8,
) !struct { []const u8, hash.HashInt(repo_opts.hash) } {
    const record = buffer[0..try segmentRecordLength(segments, io, repo_dir, location)];
    const file = try segmentFile(segments, io, repo_dir, @intCast(location >> 32), false);
    if (try file.readPositionalAll(io, record, location & std.math.maxInt(u32)) != record.len) return error.WrongChunkSize;
    return .{ record, hash.bytesToInt(repo_opts.hash, record[record_size_len + @sizeOf(CompressKind) ..][0..comptime hash.byteLen(repo_opts.hash)]) };
}

// delete segment files. the handles are only a cache, so all of them are
// closed first.
pub fn deleteSegments(segments: *SegmentFiles, io: std.Io, repo_dir: std.Io.Dir, old: []const Segment) !void {
    try syncSegment(segments, io);
    segments.deinit(io);
    segments.handles = @splat(null);
    for (old) |segment| {
        var path_buffer: [32]u8 = undefined;
        repo_dir.deleteFile(io, try std.mem.print(&path_buffer, "segments/{d}", .{segment.number})) catch |err| switch (err) {
            error.FileNotFound => {},
            else => |e| return e,
        };
    }
}

// check a chunk record against the expected size and its chunk hash, and
// decompress it into `buf` if necessary
fn decodeChunk(record: []const u8, chunk_size: usize, buf: []u8) !void {
    if (record.len < chunk_record_header_size or chunk_size > buf.len) return error.WrongChunkSize;
    const kind = std.enums.fromInt(CompressKind, record[0]) orelse return error.InvalidEnumTag;
    const payload = record[chunk_record_header_size..];
    const chunk = switch (kind) {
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
    if (!std.mem.eql(u8, &chunkHash(chunk), record[@sizeOf(CompressKind)..chunk_record_header_size])) return error.WrongChunkHash;

    // an uncompressed payload still points into the record, so copy it
    if (kind == .none) @memcpy(buf[0..chunk.len], chunk);
}

// read the chunk record that starts at `position` into `record_buffer`,
// then decode it into `buf`
fn readRecord(
    comptime repo_opts: rp.RepoOpts(.xit),
    db: *rp.Repo(.xit, repo_opts).DB,
    position: u64,
    record_size: u32,
    chunk_size: usize,
    record_buffer: []u8,
    buf: []u8,
) !void {
    if (record_size > record_buffer.len) return error.WrongChunkSize;
    var reader = db.core.reader();
    try reader.seekTo(position);
    try reader.interface.readSliceAll(record_buffer[0..record_size]);
    try decodeChunk(record_buffer[0..record_size], chunk_size, buf);
}

// temporary old chunk layout support: the size of an entry in the blob that
// starts an old chunked object's list
const stored_entry_size = @sizeOf(u32) + @sizeOf(u64);

// temporary old chunk layout support: an old chunked object's entry paired
// with the position of its record
const ChunkEntry = struct {
    position: u64,
    size: u32,
    end_offset: u64,
};

// temporary old chunk layout support: the position of a chunk record's xitdb
// byte-array header, which identifies the record
pub fn chunkRecordPosition(cursor: anytype) !u64 {
    const slot = try cursor.slot();
    if (slot.tag != .bytes) return error.UnexpectedTag;
    return slot.value;
}

// temporary old chunk layout support: the index of the chunk covering
// `position`, or null if the position is past the last chunk. binary search
// for the first chunk whose end offset is greater than the position.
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

pub fn ChunkObjectReader(comptime repo_opts: rp.RepoOpts(.xit)) type {
    return struct {
        core: *rp.Repo(.xit, repo_opts).Core,
        io: std.Io,
        allocator: std.mem.Allocator,
        content_cursor: rp.Repo(.xit, repo_opts).DB.Cursor(.read_only),
        content: Content,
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
        // a multi-chunk object's entries, loaded on the first read. they are
        // tiny compared to the object (one per chunk, and chunks are thousands
        // of bytes). the map that locates their chunks is opened then too.
        entries: []const u8,
        chunk_map: ?rp.Repo(.xit, repo_opts).DB.CountedHashMap(.read_only),
        // temporary old chunk layout support: an old chunked object's entries,
        // built on the first read
        chunk_info: ?[]ChunkEntry,

        const Content = union(enum) {
            // the record of an inline object
            inline_record: ChunkLocation,
            // the moment the object was read from, whose map locates its chunks
            segment_entries: rp.Repo(.xit, repo_opts).DB.HashMap(.read_only),
            // temporary old chunk layout support
            chunk_list,
        };

        pub fn init(
            state: rp.Repo(.xit, repo_opts).State(.read_only),
            io: std.Io,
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
            var content: Content = undefined;
            const value_slot = try kv_pair.value_cursor.slot();
            const object_size = if (value_slot.tag == .bytes and value_slot.full) blk: {
                // a tagged value is an inline object. one read gets the byte
                // array's length and the object size in front of the record.
                var head: [@sizeOf(u64) + inline_size_len]u8 = undefined;
                var reader = state.core.db.core.reader();
                try reader.seekTo(value_slot.value);
                try reader.interface.readSliceAll(&head);
                const value_size = std.mem.readInt(u64, head[0..@sizeOf(u64)], .big);
                const record_size = std.math.cast(u32, std.math.sub(u64, value_size, inline_size_len) catch return error.WrongChunkSize) orelse return error.WrongChunkSize;
                content = .{ .inline_record = .{ .position = value_slot.value + head.len, .size = record_size } };
                break :blk std.mem.readInt(u32, head[@sizeOf(u64)..], .big);
            } else if (value_slot.tag == .bytes) blk: {
                // untagged bytes are segment entries. the last end offset is the object size.
                content = .{ .segment_entries = state.extra.moment.* };
                var read_buffer: [@sizeOf(u64)]u8 = undefined;
                var reader = try kv_pair.value_cursor.reader(&read_buffer);
                if (reader.size == 0 or reader.size % segment_entry_size != 0) return error.WrongChunkInfoSize;
                try reader.seekTo(reader.size - @sizeOf(u64));
                break :blk try reader.interface.takeInt(u64, .big);
            } else blk: {
                // temporary old chunk layout support: the last end offset in the entries is the object size
                content = .chunk_list;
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
                .core = state.core,
                .io = io,
                .allocator = allocator,
                .content_cursor = kv_pair.value_cursor,
                .content = content,
                .position = 0,
                .header = .{
                    .kind = try obj.ObjectKind.init(object_kind_name),
                    .size = object_size,
                },
                .chunk_cache = &.{},
                .record_buffer = &.{},
                .cache_start = 0,
                .cache_end = 0,
                .entries = &.{},
                .chunk_map = null,
                .chunk_info = null,
            };
        }

        pub fn deinit(self: *ChunkObjectReader(repo_opts), _: std.Io, allocator: std.mem.Allocator) void {
            // temporary old chunk layout support
            if (self.chunk_info) |chunk_info| allocator.free(chunk_info);
            allocator.free(self.chunk_cache);
            allocator.free(self.record_buffer);
            allocator.free(self.entries);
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
                // the record buffer leaves room for a segment record's size, and
                // the cache has 1 more byte so streamRemaining can drain a
                // full-sized chunk
                const max_chunk_size: usize = @intCast(@min(self.header.size, large_chunk_sizes.max_size));
                if (self.chunk_cache.len == 0) {
                    const record_buffer = try self.allocator.alloc(u8, record_size_len + chunk_record_header_size + max_chunk_size);
                    errdefer self.allocator.free(record_buffer);
                    self.chunk_cache = try self.allocator.alloc(u8, max_chunk_size + 1);
                    self.record_buffer = record_buffer;
                }

                switch (self.content) {
                    // an inline object is a single record covering the whole object
                    .inline_record => |location| {
                        const object_size = std.math.cast(usize, self.header.size) orelse return error.WrongChunkSize;
                        try readRecord(repo_opts, &self.core.db, location.position, location.size, object_size, self.record_buffer, self.chunk_cache);
                        self.cache_start = 0;
                        self.cache_end = self.header.size;
                    },
                    .segment_entries => |moment| {
                        const chunk_map = self.chunk_map orelse opened: {
                            const map_cursor = (try moment.getCursor(hash.hashInt(repo_opts.hash, "chunk-hash->segment-offset"))) orelse return error.ChunkNotFound;
                            const map = try rp.Repo(.xit, repo_opts).DB.CountedHashMap(.read_only).init(map_cursor);
                            self.chunk_map = map;
                            break :opened map;
                        };
                        if (self.entries.len == 0) self.entries = try self.content_cursor.readBytesAlloc(self.allocator, null);
                        const entries = self.entries;

                        // binary search for the first chunk whose end offset is greater than the position
                        const end_offset_at = segment_entry_size - @sizeOf(u64);
                        const count = entries.len / segment_entry_size;
                        var left: usize = 0;
                        var right: usize = count;
                        while (left < right) {
                            const mid = left + ((right - left) / 2);
                            if (self.position < std.mem.readInt(u64, entries[mid * segment_entry_size + end_offset_at ..][0..@sizeOf(u64)], .big)) right = mid else left = mid + 1;
                        }

                        // entries come from the database, so a damaged one must be
                        // an error, not a panic. the last end offset is the object
                        // size, which the position is below, so whatever they hold,
                        // the search lands on a chunk whose start is at or before
                        // the position and whose end is past it.
                        const entry = entries[left * segment_entry_size ..][0..segment_entry_size];
                        const chunk_hash = entry[0..end_offset_at];
                        const chunk_start = if (left == 0) 0 else std.mem.readInt(u64, entries[left * segment_entry_size - @sizeOf(u64) ..][0..@sizeOf(u64)], .big);
                        const chunk_end = std.mem.readInt(u64, entry[end_offset_at..], .big);
                        if (chunk_end > self.header.size or chunk_end - chunk_start > max_chunk_size) return error.WrongChunkSize;
                        const chunk_size: usize = @intCast(chunk_end - chunk_start);

                        const location_cursor = (try chunk_map.getCursor(hash.bytesToInt(repo_opts.hash, chunk_hash[0..comptime hash.byteLen(repo_opts.hash)]))) orelse return error.ChunkNotFound;
                        const location = try location_cursor.readUint();

                        // a stored payload is never longer than its chunk, so one
                        // read gets the record and its size, unless the file ends
                        // first
                        const read_buffer = self.record_buffer[0 .. record_size_len + chunk_record_header_size + chunk_size];
                        const file = try segmentFile(&self.core.segment_files, self.io, self.core.repo_dir, @intCast(location >> 32), false);
                        const read_len = try file.readPositionalAll(self.io, read_buffer, location & std.math.maxInt(u32));
                        if (read_len < record_size_len) return error.WrongChunkSize;
                        const record_size = std.mem.readInt(u32, read_buffer[0..record_size_len], .big);
                        if (record_size < chunk_record_header_size or record_size > read_len - record_size_len) return error.WrongChunkSize;
                        const record = read_buffer[record_size_len..][0..record_size];
                        // a record is checked against its own hash, so this is what
                        // makes it the chunk the object names
                        if (!std.mem.eql(u8, record[@sizeOf(CompressKind)..chunk_record_header_size], chunk_hash)) return error.WrongChunkHash;
                        try decodeChunk(record, chunk_size, self.chunk_cache);

                        self.cache_start = chunk_start;
                        self.cache_end = chunk_end;
                    },
                    // temporary old chunk layout support
                    .chunk_list => try self.readListChunk(),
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

        // temporary old chunk layout support: read the chunk record covering
        // the position into the cache
        fn readListChunk(self: *ChunkObjectReader(repo_opts)) !void {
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
            try readRecord(repo_opts, &self.core.db, entry.position + @sizeOf(u64), entry.size, chunk_size, self.record_buffer, self.chunk_cache);
            self.cache_start = object_offset;
            self.cache_end = entry.end_offset;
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
