const std = @import("std");
const hash = @import("./hash.zig");
const rp = @import("./repo.zig");
const obj = @import("./object.zig");
const fs = @import("./fs.zig");
const pkt = @import("./net/server/pkt.zig");

pub const PackReader = union(enum) {
    file: struct {
        io: std.Io,
        allocator: std.mem.Allocator,
        dir: std.Io.Dir,
        file_name: []const u8,
        file: std.Io.File,
        file_reader: *std.Io.File.Reader,
        file_reader_buffer: []u8,
    },
    stream: struct {
        counting_reader: *CountingReader,
    },

    const buffer_size = 4 * 1024;

    pub fn initFile(io: std.Io, allocator: std.mem.Allocator, dir: std.Io.Dir, file_name: []const u8) !PackReader {
        const file = try dir.openFile(io, file_name, .{ .mode = .read_only });
        errdefer file.close(io);

        const buffer = try allocator.alloc(u8, buffer_size);
        errdefer allocator.free(buffer);

        const file_reader = try allocator.create(std.Io.File.Reader);
        errdefer allocator.destroy(file_reader);
        file_reader.* = file.reader(io, buffer);

        var dir_copy = try dir.openDir(io, ".", .{});
        errdefer dir_copy.close(io);

        const file_name_copy = try allocator.dupe(u8, file_name);
        errdefer allocator.free(file_name_copy);

        return .{
            .file = .{
                .io = io,
                .allocator = allocator,
                .dir = dir_copy,
                .file_name = file_name_copy,
                .file = file,
                .file_reader = file_reader,
                .file_reader_buffer = buffer,
            },
        };
    }

    pub fn initStream(counting_reader: *CountingReader) PackReader {
        return .{
            .stream = .{
                .counting_reader = counting_reader,
            },
        };
    }

    pub fn deinit(self: *PackReader) void {
        switch (self.*) {
            .file => |*file| {
                file.dir.close(file.io);
                file.allocator.free(file.file_name);
                file.file.close(file.io);
                file.allocator.free(file.file_reader_buffer);
                file.allocator.destroy(file.file_reader);
            },
            .stream => {},
        }
    }

    pub fn dupe(self: *const PackReader) !PackReader {
        switch (self.*) {
            .file => |*file| return try .initFile(file.io, file.allocator, file.dir, file.file_name),
            .stream => |*stream| return .initStream(stream.counting_reader),
        }
    }

    pub fn seekTo(self: *PackReader, position: u64) !void {
        switch (self.*) {
            .file => |*file| try file.file_reader.seekTo(position),
            // stream-based PackReaders can't seek, so unless we are trying to seek
            // to the position that we are already at, we have to return an error
            .stream => |*stream| if (position != stream.counting_reader.logicalPos()) {
                return error.Unseekable;
            },
        }
    }

    pub fn logicalPos(self: *const PackReader) u64 {
        switch (self.*) {
            .file => |*file| return file.file_reader.logicalPos(),
            .stream => |*stream| return stream.counting_reader.logicalPos(),
        }
    }

    pub fn reader(self: *PackReader) *std.Io.Reader {
        switch (self.*) {
            .file => |*file| return &file.file_reader.interface,
            .stream => |*stream| return &stream.counting_reader.interface,
        }
    }
};

/// wraps a `*std.Io.Reader` and tracks the total number of bytes consumed,
/// providing a `logicalPos` method analogous to `std.Io.File.Reader.logicalPos`.
pub const CountingReader = struct {
    inner: *std.Io.Reader,
    pos: u64 = 0,
    interface: std.Io.Reader,

    pub fn init(inner: *std.Io.Reader, buffer: []u8) CountingReader {
        return .{
            .inner = inner,
            .interface = .{
                .vtable = &.{
                    .stream = streamFn,
                    .discard = discardFn,
                },
                .buffer = buffer,
                .seek = 0,
                .end = 0,
            },
        };
    }

    fn streamFn(r: *std.Io.Reader, w: *std.Io.Writer, limit: std.Io.Limit) std.Io.Reader.StreamError!usize {
        const self: *CountingReader = @fieldParentPtr("interface", r);
        const n = try self.inner.stream(w, limit);
        self.pos += n;
        return n;
    }

    fn discardFn(r: *std.Io.Reader, limit: std.Io.Limit) std.Io.Reader.Error!usize {
        const self: *CountingReader = @fieldParentPtr("interface", r);
        const n = try self.inner.discard(limit);
        self.pos += n;
        return n;
    }

    pub fn logicalPos(self: *const CountingReader) u64 {
        return self.pos - self.interface.bufferedLen();
    }
};

// maps a pack offset to the oid of the object written at it, so an ofs_delta
// can be rewritten as a ref_delta and read its base from the object store.
// one entry per object in the pack would be hundreds of megabytes of heap for
// a large push, so the entries are kept in a scratch database instead.
pub fn OffsetToOid(comptime hash_kind: hash.HashKind) type {
    return struct {
        map: DB.HashMap(.read_write),

        // the offsets are already u64, so they are used as the keys directly
        pub const DB = @import("xitdb").Database(.buffered_file, u64);
        const oid_len = hash.byteLen(hash_kind);

        // `cursor` is the root of the scratch database (see copyFromPackIterator)
        pub fn init(cursor: DB.Cursor(.read_write)) !OffsetToOid(hash_kind) {
            return .{ .map = try DB.HashMap(.read_write).init(cursor) };
        }

        pub fn put(self: *OffsetToOid(hash_kind), offset: u64, oid: *const [oid_len]u8) !void {
            try self.map.put(offset, .{ .bytes = oid });
        }

        pub fn get(self: *OffsetToOid(hash_kind), offset: u64) !?[oid_len]u8 {
            const cursor = (try self.map.getCursor(offset)) orelse return null;
            var oid: [oid_len]u8 = @splat(0);
            const bytes = try cursor.readBytes(&oid);
            if (bytes.len != oid_len) return error.InvalidOffsetEntry;
            return oid;
        }
    };
}

pub fn PackIterator(comptime repo_kind: rp.RepoKind, comptime repo_opts: rp.RepoOpts(repo_kind)) type {
    return struct {
        io: std.Io,
        allocator: std.mem.Allocator,
        pack_reader: *PackReader,
        start_position: u64,
        object_count: u32,
        object_index: u32,
        pack_obj_rdr: ?PackObjectReader(repo_kind, repo_opts),

        pub fn init(io: std.Io, allocator: std.mem.Allocator, pack_reader: *PackReader) !PackIterator(repo_kind, repo_opts) {
            // parse header
            const sig = try pack_reader.reader().takeArray(4);
            if (!std.mem.eql(u8, "PACK", sig)) {
                return error.InvalidPackFileSig;
            }
            const version = try pack_reader.reader().takeInt(u32, .big);
            if (version != 2) {
                return error.InvalidPackFileVersion;
            }
            const obj_count = try pack_reader.reader().takeInt(u32, .big);

            return .{
                .io = io,
                .allocator = allocator,
                .pack_reader = pack_reader,
                .start_position = pack_reader.logicalPos(),
                .object_count = obj_count,
                .object_index = 0,
                .pack_obj_rdr = null,
            };
        }

        pub fn next(
            self: *PackIterator(repo_kind, repo_opts),
            state: rp.Repo(repo_kind, repo_opts).State(.read_only),
            offset_to_oid_maybe: ?*OffsetToOid(repo_opts.hash),
        ) !?*PackObjectReader(repo_kind, repo_opts) {
            if (self.object_index == self.object_count) {
                return null;
            }

            if (self.pack_obj_rdr) |*pack_obj_rdr| {
                if (pack_obj_rdr.stream.end_position) |end_pos| {
                    self.start_position = end_pos;
                } else {
                    return error.PackObjectReaderNotDeinited;
                }
            }

            const start_position = self.start_position;

            var pack_obj_rdr = try PackObjectReader(repo_kind, repo_opts).initAtPosition(self.allocator, self.pack_reader, start_position);
            errdefer pack_obj_rdr.deinit(self.io, self.allocator);

            switch (pack_obj_rdr.internal) {
                .basic => {},
                .delta => |*delta| switch (delta.init) {
                    .ofs => |*ofs| {
                        // `offset_to_oid` lets you look up the oid of  the object at
                        // the given offset. this is possible if we are writing each
                        // object in the pack file as loose objects. it allows us to
                        // turn ofs_delta objects into ref_delta objects (i.e., they
                        // read their base object as a loose object rather than trying
                        // to read it from this pack file). this is especially important
                        // for stream-based PackReaders, because they can't seek, so
                        // reading it from a loose object is the easiest thing to do.
                        if (offset_to_oid_maybe) |offset_to_oid| {
                            if (try offset_to_oid.get(ofs.position)) |oid| {
                                delta.init = .{
                                    .ref = .{
                                        .oid_hex = std.fmt.bytesToHex(oid, .lower),
                                    },
                                };
                            }
                        }
                        try pack_obj_rdr.initDeltaAndCache(self.io, self.allocator, state);
                    },
                    .ref => try pack_obj_rdr.initDeltaAndCache(self.io, self.allocator, state),
                },
            }

            self.object_index += 1;

            self.pack_obj_rdr = pack_obj_rdr;
            return &(self.pack_obj_rdr orelse unreachable);
        }
    };
}

/// used as the type for base objects within delta objects. this is necessary
/// because ref delta objects just contain an oid and must be looked up in
/// the backend's object store. for the xit backend, that means it needs to
/// look it up in the chunk object store. the git backend will never do that,
/// which is why you see all those `unreachable`s.
fn GitOrXitObjectReader(comptime repo_kind: rp.RepoKind, comptime repo_opts: rp.RepoOpts(repo_kind)) type {
    return union(enum) {
        git: LooseOrPackObjectReader(repo_kind, repo_opts),
        xit: ChunkObjectReader,

        const ChunkObjectReader = switch (repo_kind) {
            .git => void,
            .xit => @import("./chunk.zig").ChunkObjectReader(repo_opts),
        };

        pub fn deinit(self: *GitOrXitObjectReader(repo_kind, repo_opts), io: std.Io, allocator: std.mem.Allocator) void {
            switch (self.*) {
                .git => |*loose_or_pack| loose_or_pack.deinit(io, allocator),
                .xit => |*chunk_reader| switch (repo_kind) {
                    .git => unreachable,
                    .xit => chunk_reader.deinit(io, allocator),
                },
            }
        }

        pub fn header(self: *const GitOrXitObjectReader(repo_kind, repo_opts)) obj.ObjectHeader {
            return switch (self.*) {
                .git => |*loose_or_pack| loose_or_pack.header(),
                .xit => |*chunk_reader| switch (repo_kind) {
                    .git => unreachable,
                    .xit => chunk_reader.header,
                },
            };
        }

        pub fn reset(self: *GitOrXitObjectReader(repo_kind, repo_opts)) anyerror!void {
            switch (self.*) {
                .git => |*loose_or_pack| try loose_or_pack.reset(),
                .xit => |*chunk_reader| switch (repo_kind) {
                    .git => unreachable,
                    .xit => try chunk_reader.reset(),
                },
            }
        }

        pub fn position(self: *const GitOrXitObjectReader(repo_kind, repo_opts)) u64 {
            return switch (self.*) {
                .git => |*loose_or_pack| switch (loose_or_pack.*) {
                    .loose => 0,
                    .pack => |*pack| switch (pack.internal) {
                        .basic => pack.relative_position,
                        .delta => |delta| if (delta.state) |base_delta_state|
                            base_delta_state.real_position
                        else
                            unreachable,
                    },
                },
                .xit => |*chunk_reader| switch (repo_kind) {
                    .git => unreachable,
                    .xit => chunk_reader.position,
                },
            };
        }

        pub fn skipBytes(self: *GitOrXitObjectReader(repo_kind, repo_opts), num_bytes: u64) !void {
            switch (self.*) {
                .git => |*loose_or_pack| try loose_or_pack.skipBytes(num_bytes),
                .xit => |*chunk_reader| switch (repo_kind) {
                    .git => unreachable,
                    .xit => chunk_reader.skipBytes(num_bytes),
                },
            }
        }

        pub fn read(self: *GitOrXitObjectReader(repo_kind, repo_opts), buf: []u8) !usize {
            return switch (self.*) {
                .git => |*loose_or_pack| try loose_or_pack.read(buf),
                .xit => |*chunk_reader| switch (repo_kind) {
                    .git => unreachable,
                    .xit => try chunk_reader.read(buf),
                },
            };
        }
    };
}

const PackObjectKind = enum(u3) {
    commit = 1,
    tree = 2,
    blob = 3,
    tag = 4,
    ofs_delta = 6,
    ref_delta = 7,
    // a corrupt pack can have any value
    _,
};

const PackObjectHeader = packed struct {
    size: u4,
    kind: PackObjectKind,
    extra: bool,
};

const PackObjectStream = struct {
    allocator: std.mem.Allocator,
    pack_reader: *PackReader,
    object_stream: union(enum) {
        zlib: struct {
            stream: *std.compress.flate.Decompress,
            stream_buffer: []u8,

            fn deinit(self: *@This(), allocator: std.mem.Allocator) void {
                allocator.destroy(self.stream);
                allocator.free(self.stream_buffer);
            }
        },
        memory: struct {
            buffer: []u8,
            interface: std.Io.Reader,
            end_position: u64,

            fn deinit(self: *@This(), allocator: std.mem.Allocator) void {
                allocator.free(self.buffer);
            }
        },
    },
    start_position: u64,
    // this is set during deinit for the sake of the PackIterator.
    // it reads this field after deinit to see where the zlib data ended.
    end_position: ?u64 = null,

    fn init(
        allocator: std.mem.Allocator,
        pack_reader_orig: *PackReader,
        start_position: u64,
    ) !PackObjectStream {
        const pack_reader = try allocator.create(PackReader);
        errdefer allocator.destroy(pack_reader);

        pack_reader.* = try pack_reader_orig.dupe();
        errdefer pack_reader.deinit();

        try pack_reader.seekTo(start_position);

        const zlib_stream_buffer = try allocator.alloc(u8, std.compress.flate.max_window_len);
        errdefer allocator.free(zlib_stream_buffer);

        const zlib_stream = try allocator.create(std.compress.flate.Decompress);
        errdefer allocator.destroy(zlib_stream);
        zlib_stream.* = .init(pack_reader.reader(), .zlib, zlib_stream_buffer);

        return .{
            .allocator = allocator,
            .pack_reader = pack_reader,
            .object_stream = .{
                .zlib = .{
                    .stream = zlib_stream,
                    .stream_buffer = zlib_stream_buffer,
                },
            },
            .start_position = start_position,
        };
    }

    fn deinit(self: *PackObjectStream) void {
        if (self.getEndPos()) |end_pos| {
            self.end_position = end_pos;
        } else |_| {}
        self.pack_reader.deinit();
        self.allocator.destroy(self.pack_reader);
        switch (self.object_stream) {
            .zlib => |*zlib| zlib.deinit(self.allocator),
            .memory => |*memory| memory.deinit(self.allocator),
        }
    }

    pub fn readIntoMemoryMaybe(self: *PackObjectStream, allocator: std.mem.Allocator, object_size: u64) !void {
        switch (self.pack_reader.*) {
            .file => {
                switch (self.object_stream) {
                    .zlib => |*zlib| {
                        // objects larger than this (in bytes) will not be read entirely into memory
                        const max_buffer_size = 50_000_000;

                        if (object_size <= max_buffer_size) {
                            try self.reset();

                            const buffer = try allocator.alloc(u8, object_size);
                            errdefer allocator.free(buffer);

                            var bytes_read: usize = 0;
                            while (bytes_read < object_size) {
                                const size = try self.read(buffer[bytes_read..]);
                                if (size == 0) {
                                    break;
                                }
                                bytes_read += size;
                            }

                            if (bytes_read != object_size) {
                                return error.EndOfStream;
                            }

                            const end_position = try self.getEndPos();

                            zlib.deinit(allocator);
                            self.object_stream = .{
                                .memory = .{
                                    .buffer = buffer,
                                    .interface = std.Io.Reader.fixed(buffer),
                                    .end_position = end_position,
                                },
                            };
                        }
                    },
                    .memory => {},
                }
            },
            .stream => {},
        }
    }

    fn reset(self: *PackObjectStream) !void {
        try self.pack_reader.seekTo(self.start_position);
        switch (self.object_stream) {
            .zlib => |*zlib| zlib.stream.* = .init(self.pack_reader.reader(), .zlib, zlib.stream_buffer),
            .memory => |*memory| memory.interface.seek = 0,
        }
    }

    fn getEndPos(self: *PackObjectStream) !u64 {
        switch (self.object_stream) {
            .zlib => |*zlib| {
                _ = try zlib.stream.reader.discardRemaining();
                return self.pack_reader.logicalPos();
            },
            .memory => |*memory| return memory.end_position,
        }
    }

    fn read(self: *PackObjectStream, dest: []u8) !usize {
        switch (self.object_stream) {
            .zlib => |*zlib| return try zlib.stream.reader.readSliceShort(dest),
            .memory => |*memory| return try memory.interface.readSliceShort(dest),
        }
    }

    fn skipBytes(self: *PackObjectStream, num_bytes: u64) !void {
        switch (self.object_stream) {
            .zlib => |*zlib| try zlib.stream.reader.discardAll64(num_bytes),
            .memory => |*memory| try memory.interface.discardAll64(num_bytes),
        }
    }
};

pub fn PackObjectReader(comptime repo_kind: rp.RepoKind, comptime repo_opts: rp.RepoOpts(repo_kind)) type {
    return struct {
        stream: PackObjectStream,
        relative_position: u64,
        size: u64,
        internal: union(enum) {
            basic: struct {
                header: obj.ObjectHeader,
            },
            delta: struct {
                init: union(enum) {
                    ofs: struct {
                        position: u64,
                    },
                    ref: struct {
                        oid_hex: [hash.hexLen(repo_opts.hash)]u8,
                    },
                },
                state: ?struct {
                    base_reader: *GitOrXitObjectReader(repo_kind, repo_opts),
                    chunk_index: usize,
                    chunk_position: u64,
                    real_position: u64,
                    chunks: std.ArrayList(DeltaChunk),
                    cache: std.array_hash_map.Auto(DeltaChunk, []const u8),
                    cache_arena: *std.heap.ArenaAllocator,
                    recon_size: u64,
                },
            },
        },

        const DeltaChunk = struct {
            kind: enum {
                add_new,
                copy_from_base,
            },
            offset: usize,
            size: usize,
        };

        // base objects larger than this (in bytes) will not be reconstructed
        // into memory to serve a delta's copy instructions. see `initCache`.
        const max_base_buffer_size = 50_000_000;

        pub fn init(
            io: std.Io,
            allocator: std.mem.Allocator,
            state: rp.Repo(repo_kind, repo_opts).State(.read_only),
            oid_hex: *const [hash.hexLen(repo_opts.hash)]u8,
        ) anyerror!PackObjectReader(repo_kind, repo_opts) {
            var pack_obj_rdr = try PackObjectReader(repo_kind, repo_opts).initWithIndex(state.core, io, allocator, oid_hex);
            errdefer pack_obj_rdr.deinit(io, allocator);
            try pack_obj_rdr.initDeltaAndCache(io, allocator, state);
            return pack_obj_rdr;
        }

        pub fn initWithoutIndex(
            io: std.Io,
            allocator: std.mem.Allocator,
            state: rp.Repo(repo_kind, repo_opts).State(.read_only),
            pack_reader: *PackReader,
            oid_hex: *const [hash.hexLen(repo_opts.hash)]u8,
        ) !PackObjectReader(repo_kind, repo_opts) {
            var iter = try PackIterator(repo_kind, repo_opts).init(io, allocator, pack_reader);

            while (try iter.next(state, null)) |pack_obj_rdr| {
                {
                    errdefer pack_obj_rdr.deinit(io, allocator);

                    // serialize object header
                    var header_bytes: [32]u8 = @splat(0);
                    const header_str = try pack_obj_rdr.header().write(&header_bytes);

                    // expose pack_obj_rdr as new interface so we can hash it
                    const Stream = struct {
                        reader: *PackObjectReader(repo_kind, repo_opts),
                        interface: std.Io.Reader,

                        fn stream(r: *std.Io.Reader, w: *std.Io.Writer, limit: std.Io.Limit) std.Io.Reader.StreamError!usize {
                            const a: *@This() = @alignCast(@fieldParentPtr("interface", r));
                            const buf = limit.slice(try w.writableSliceGreedy(1));
                            const n = a.reader.read(buf) catch return error.ReadFailed;
                            if (n == 0) return error.EndOfStream;
                            w.advance(n);
                            return n;
                        }
                    };
                    var reader_buffer: [repo_opts.buffer_size]u8 = @splat(0);
                    var stream = Stream{
                        .reader = pack_obj_rdr,
                        .interface = .{
                            .buffer = &reader_buffer,
                            .vtable = &.{ .stream = Stream.stream },
                            .seek = 0,
                            .end = 0,
                        },
                    };

                    var oid: [hash.byteLen(repo_opts.hash)]u8 = @splat(0);
                    try hash.hashReader(repo_opts.hash, repo_opts.read_size, &stream.interface, header_str, &oid);

                    if (std.mem.eql(u8, oid_hex, &std.fmt.bytesToHex(oid, .lower))) {
                        try pack_obj_rdr.reset();
                        return pack_obj_rdr.*;
                    }
                }

                pack_obj_rdr.deinit(io, allocator);
            }

            return error.ObjectNotFound;
        }

        fn initWithIndex(
            core: *rp.Repo(repo_kind, repo_opts).Core,
            io: std.Io,
            allocator: std.mem.Allocator,
            oid_hex: *const [hash.hexLen(repo_opts.hash)]u8,
        ) !PackObjectReader(repo_kind, repo_opts) {
            var pack_dir = try core.repo_dir.openDir(io, "objects/pack", .{ .iterate = true });
            defer pack_dir.close(io);

            const pack_offset = try searchPackIndexes(repo_opts.hash, io, pack_dir, oid_hex);

            const pack_prefix = "pack-";
            const pack_suffix = ".pack";
            const pack_file_name_len = pack_prefix.len + comptime hash.hexLen(repo_opts.hash) + pack_suffix.len;

            var file_name_buf: [pack_file_name_len]u8 = @splat(0);
            const file_name = try std.mem.print(&file_name_buf, "{s}{s}{s}", .{ pack_prefix, pack_offset.pack_id, pack_suffix });

            var pack_reader = try PackReader.initFile(io, allocator, pack_dir, file_name);
            defer pack_reader.deinit();

            // parse header
            const sig = try pack_reader.reader().takeArray(4);
            if (!std.mem.eql(u8, "PACK", sig)) {
                return error.InvalidPackFileSig;
            }
            const version = try pack_reader.reader().takeInt(u32, .big);
            if (version != 2) {
                return error.InvalidPackFileVersion;
            }
            _ = try pack_reader.reader().takeInt(u32, .big); // number of objects

            return try PackObjectReader(repo_kind, repo_opts).initAtPosition(allocator, &pack_reader, pack_offset.value);
        }

        fn initAtPosition(
            allocator: std.mem.Allocator,
            pack_reader: *PackReader,
            position: u64,
        ) !PackObjectReader(repo_kind, repo_opts) {
            try pack_reader.seekTo(position);
            const reader = pack_reader.reader();

            // parse object header
            const obj_header: PackObjectHeader = @bitCast(try reader.takeByte());

            // get size of object (little endian variable length format)
            var size: u64 = obj_header.size;
            {
                var shift: u6 = @bitSizeOf(@TypeOf(obj_header.size));
                var cont = obj_header.extra;
                while (cont) {
                    const next_byte: packed struct {
                        value: u7,
                        extra: bool,
                    } = @bitCast(try reader.takeByte());
                    cont = next_byte.extra;
                    const value: u64 = next_byte.value;
                    size |= (value << shift);
                    shift = std.math.add(u6, shift, 7) catch return error.InvalidPackObject;
                }
            }

            switch (obj_header.kind) {
                inline .commit, .tree, .blob, .tag => |pack_obj_kind| {
                    const start_position = pack_reader.logicalPos();

                    var stream = try PackObjectStream.init(allocator, pack_reader, start_position);
                    errdefer stream.deinit();

                    try stream.readIntoMemoryMaybe(allocator, size);

                    return .{
                        .stream = stream,
                        .relative_position = 0,
                        .size = size,
                        .internal = .{
                            .basic = .{
                                .header = .{
                                    .kind = switch (pack_obj_kind) {
                                        .commit => .commit,
                                        .tree => .tree,
                                        .blob => .blob,
                                        .tag => .tag,
                                        else => comptime unreachable,
                                    },
                                    .size = size,
                                },
                            },
                        },
                    };
                },
                .ofs_delta => {
                    // get offset (big endian variable length format)
                    var offset: u64 = 0;
                    {
                        while (true) {
                            const next_byte: packed struct {
                                value: u7,
                                extra: bool,
                            } = @bitCast(try reader.takeByte());
                            offset = (offset << 7) | next_byte.value;
                            // the base must come before this object in the pack
                            if (offset >= position) return error.InvalidPackObject;
                            if (!next_byte.extra) {
                                break;
                            }
                            offset += 1; // "offset encoding" https://git-scm.com/docs/pack-format
                        }
                        if (offset == 0) return error.InvalidPackObject;
                    }

                    const start_position = pack_reader.logicalPos();

                    var stream = try PackObjectStream.init(allocator, pack_reader, start_position);
                    errdefer stream.deinit();

                    return .{
                        .stream = stream,
                        .relative_position = 0,
                        .size = size,
                        .internal = .{
                            .delta = .{
                                .init = .{
                                    .ofs = .{
                                        .position = position - offset,
                                    },
                                },
                                .state = null,
                            },
                        },
                    };
                },
                .ref_delta => {
                    const base_oid = try reader.takeArray(hash.byteLen(repo_opts.hash));

                    const start_position = pack_reader.logicalPos();

                    var stream = try PackObjectStream.init(allocator, pack_reader, start_position);
                    errdefer stream.deinit();

                    return .{
                        .stream = stream,
                        .relative_position = 0,
                        .size = size,
                        .internal = .{
                            .delta = .{
                                .init = .{
                                    .ref = .{
                                        .oid_hex = std.fmt.bytesToHex(base_oid, .lower),
                                    },
                                },
                                .state = null,
                            },
                        },
                    };
                },
                _ => return error.InvalidPackObject,
            }
        }

        fn initDeltaAndCache(
            self: *PackObjectReader(repo_kind, repo_opts),
            io: std.Io,
            allocator: std.mem.Allocator,
            state: rp.Repo(repo_kind, repo_opts).State(.read_only),
        ) !void {
            // make a list of the chain of deltified objects,
            // and initialize each one. we can't do this during the initial
            // creation of the PackObjectReader because it would cause them
            // to be initialized recursively. since delta chains can get
            // really long, that can lead to a stack overflow.
            var delta_objects: std.ArrayList(*PackObjectReader(repo_kind, repo_opts)) = .empty;
            defer delta_objects.deinit(allocator);
            var last_object = self;
            while (last_object.internal == .delta) {
                // ref deltas create their base object with `init`, which fully
                // initializes it and everything below it in the chain, so if we
                // run into an already-initialized object we're done.
                if (last_object.internal.delta.state != null) break;

                try last_object.initDelta(io, allocator, state);
                try delta_objects.append(allocator, last_object);
                last_object = if (last_object.internal.delta.state) |delta_state|
                    switch (delta_state.base_reader.*) {
                        .git => |*loose_or_pack| switch (loose_or_pack.*) {
                            .loose => break,
                            .pack => |*pack| pack,
                        },
                        .xit => break,
                    }
                else
                    // delta object wasn't initialized
                    unreachable;
            }

            // initialize the cache for each deltified object, starting
            // with the one at the end of the chain. we need to cache
            // "copy_from_base" delta transformations for performance.
            // the base object could itself be a deltified object, so
            // trying to read the data on the fly could lead to a very
            // slow recursive descent into madness.
            for (0..delta_objects.items.len) |i| {
                const delta_object = delta_objects.items[delta_objects.items.len - i - 1];
                try delta_object.initCache(allocator);
            }
        }

        fn initDelta(
            self: *PackObjectReader(repo_kind, repo_opts),
            io: std.Io,
            allocator: std.mem.Allocator,
            state: rp.Repo(repo_kind, repo_opts).State(.read_only),
        ) !void {
            const base_reader = try allocator.create(GitOrXitObjectReader(repo_kind, repo_opts));
            errdefer allocator.destroy(base_reader);

            base_reader.* = switch (self.internal.delta.init) {
                .ofs => |ofs| blk: {
                    var pack_reader = try self.stream.pack_reader.dupe();
                    defer pack_reader.deinit();
                    break :blk .{ .git = .{ .pack = try PackObjectReader(repo_kind, repo_opts).initAtPosition(allocator, &pack_reader, ofs.position) } };
                },
                .ref => |ref| switch (repo_kind) {
                    .git => .{ .git = try LooseOrPackObjectReader(repo_kind, repo_opts).init(state, io, allocator, &ref.oid_hex) },
                    .xit => .{ .xit = try GitOrXitObjectReader(repo_kind, repo_opts).ChunkObjectReader.init(state, io, allocator, &ref.oid_hex) },
                },
            };
            errdefer base_reader.deinit(io, allocator);

            var bytes_read: u64 = 0;

            const zlib_stream = self.stream.object_stream.zlib.stream;

            // get size of base object (little endian variable length format)
            var base_size: u64 = 0;
            {
                var shift: u6 = 0;
                var cont = true;
                while (cont) {
                    const next_byte: packed struct {
                        value: u7,
                        extra: bool,
                    } = @bitCast(try zlib_stream.reader.takeByte());
                    bytes_read += 1;
                    cont = next_byte.extra;
                    const value: u64 = next_byte.value;
                    base_size |= (value << shift);
                    shift = std.math.add(u6, shift, 7) catch return error.InvalidPackObject;
                }
            }

            // get size of reconstructed object (little endian variable length format)
            var recon_size: u64 = 0;
            {
                var shift: u6 = 0;
                var cont = true;
                while (cont) {
                    const next_byte: packed struct {
                        value: u7,
                        extra: bool,
                    } = @bitCast(try zlib_stream.reader.takeByte());
                    bytes_read += 1;
                    cont = next_byte.extra;
                    const value: u64 = next_byte.value;
                    recon_size |= (value << shift);
                    shift = std.math.add(u6, shift, 7) catch return error.InvalidPackObject;
                }
            }

            var chunks: std.ArrayList(DeltaChunk) = .empty;
            errdefer chunks.deinit(allocator);

            var cache: std.array_hash_map.Auto(DeltaChunk, []const u8) = .empty;
            errdefer cache.deinit(allocator);

            const cache_arena = try allocator.create(std.heap.ArenaAllocator);
            cache_arena.* = std.heap.ArenaAllocator.init(allocator);
            errdefer {
                cache_arena.deinit();
                allocator.destroy(cache_arena);
            }

            while (bytes_read < self.size) {
                const next_byte: packed struct {
                    value: u7,
                    high_bit: u1,
                } = @bitCast(try zlib_stream.reader.takeByte());
                bytes_read += 1;

                switch (next_byte.high_bit) {
                    // add new data
                    0 => {
                        if (next_byte.value == 0) { // reserved instruction
                            continue;
                        }
                        const chunk = DeltaChunk{
                            .kind = .add_new,
                            .offset = bytes_read,
                            .size = next_byte.value,
                        };
                        try chunks.append(allocator, chunk);
                        // stream-based pack readers can't seek, so we need to cache the add_new
                        // instructions in memory to enable us to read delta objects. file-based
                        // pack readers can seek, so we choose not to cache this instruction in
                        // order to reduce memory use.
                        switch (self.stream.pack_reader.*) {
                            .file => try zlib_stream.reader.discardAll64(next_byte.value),
                            .stream => {
                                var writer = std.Io.Writer.Allocating.init(cache_arena.allocator());
                                try zlib_stream.reader.streamExact(&writer.writer, next_byte.value);
                                try cache.put(allocator, chunk, writer.written());
                            },
                        }
                        bytes_read += next_byte.value;
                    },
                    // copy data
                    1 => {
                        var vals: [7]u8 = @splat(0);
                        var i: u3 = 0;
                        for (&vals) |*val| {
                            const mask: u7 = @as(u7, 1) << i;
                            i += 1;
                            if (next_byte.value & mask != 0) {
                                val.* = try zlib_stream.reader.takeByte();
                                bytes_read += 1;
                            }
                        }
                        const copy_offset = std.mem.readInt(u32, vals[0..4], .little);
                        const copy_size = std.mem.readInt(u24, vals[4..], .little);
                        const chunk = DeltaChunk{
                            .kind = .copy_from_base,
                            .offset = copy_offset,
                            .size = if (copy_size == 0) 0x10000 else copy_size,
                        };
                        try chunks.append(allocator, chunk);
                        // copy_from_base instructions must always be cached in memory
                        // for performance. however, we won't read the data yet. if
                        // the base object is also a delta object, we will delay reading
                        // until we call `initCache` so we can read the chain of delta
                        // objects in the correct order.
                        try cache.put(allocator, chunk, "");
                    },
                }
            }

            const SortCtx = struct {
                keys: []DeltaChunk,
                pub fn lessThan(ctx: @This(), a_index: usize, b_index: usize) bool {
                    const a_loc = ctx.keys[a_index];
                    const b_loc = ctx.keys[b_index];
                    if (a_loc.offset == b_loc.offset) {
                        return a_loc.size > b_loc.size;
                    }
                    return a_loc.offset < b_loc.offset;
                }
            };
            cache.sort(SortCtx{ .keys = cache.keys() });

            try self.stream.readIntoMemoryMaybe(allocator, self.size);

            self.* = .{
                .stream = self.stream,
                .relative_position = bytes_read,
                .size = self.size,
                .internal = .{
                    .delta = .{
                        .init = self.internal.delta.init,
                        .state = .{
                            .base_reader = base_reader,
                            .chunk_index = 0,
                            .chunk_position = 0,
                            .real_position = bytes_read,
                            .chunks = chunks,
                            .cache = cache,
                            .cache_arena = cache_arena,
                            .recon_size = recon_size,
                        },
                    },
                },
            };
        }

        fn initCache(self: *PackObjectReader(repo_kind, repo_opts), allocator: std.mem.Allocator) !void {
            const delta_state = if (self.internal.delta.state) |*state| state else unreachable;

            // a stream-only base reader can't seek backwards, so serving each
            // copy_from_base chunk from it means resetting the base and
            // re-materializing everything in front of the chunk, once per chunk.
            // that is quadratic in the base object's size, and it happens at every
            // level of the delta chain. reconstruct the base once up front instead
            // and copy out of that.
            const base_buffer: ?[]u8 = blk: {
                // the xit backend's reader seeks in O(1) and decompresses only the
                // chunk it needs, so it has no prefix to re-materialize
                switch (delta_state.base_reader.*) {
                    .git => {},
                    .xit => break :blk null,
                }

                // a base too large to hold in memory uses the slow path below
                const base_size = delta_state.base_reader.header().size;
                if (base_size > max_base_buffer_size) break :blk null;

                const buffer = try allocator.alloc(u8, @intCast(base_size));
                errdefer allocator.free(buffer);

                try delta_state.base_reader.reset();
                var read_so_far: usize = 0;
                while (read_so_far < buffer.len) {
                    const read_size = try delta_state.base_reader.read(buffer[read_so_far..]);
                    if (read_size == 0) break;
                    read_so_far += read_size;
                }
                if (read_so_far != buffer.len) return error.UnexpectedEndOfStream;

                break :blk buffer;
            };
            defer if (base_buffer) |buffer| allocator.free(buffer);

            const keys = delta_state.cache.keys();
            const values = delta_state.cache.values();
            for (keys, values, 0..) |location, *value, i| {
                // the value has already been set
                if (value.len > 0) continue;

                // if the value is a subset of the previous value, just get a slice of it.
                // this is only valid between two copy_from_base chunks: their `offset` is a
                // position in the base object, so a smaller copy at the same offset is a
                // prefix of the larger one. add_new chunks also live in this cache (for
                // stream-based pack readers) but their `offset` is a position in the delta
                // instruction stream, an unrelated coordinate space, so they must never be
                // used as the source of this slice.
                if (i > 0 and
                    location.kind == .copy_from_base and
                    keys[i - 1].kind == .copy_from_base and
                    location.offset == keys[i - 1].offset and
                    location.size < keys[i - 1].size)
                {
                    const last_buffer = values[i - 1];
                    value.* = last_buffer[0..location.size];
                    continue;
                }

                // the whole base object is in memory, so just copy out of it
                if (base_buffer) |base| if (location.kind == .copy_from_base) {
                    const end = location.offset + location.size;
                    if (end > base.len) return error.UnexpectedEndOfStream;
                    const buffer = try delta_state.cache_arena.allocator().alloc(u8, location.size);
                    @memcpy(buffer, base[location.offset..end]);
                    value.* = buffer;
                    continue;
                };

                // seek the base reader to the correct position
                try delta_state.base_reader.reset();
                const position = delta_state.base_reader.position();
                const bytes_to_skip = location.offset - position;
                try delta_state.base_reader.skipBytes(bytes_to_skip);

                // read into the buffer and put it in the cache
                const buffer = try delta_state.cache_arena.allocator().alloc(u8, location.size);
                var read_so_far: usize = 0;
                while (read_so_far < buffer.len) {
                    const amt = @min(buffer.len - read_so_far, 2048);
                    const read_size = try delta_state.base_reader.read(buffer[read_so_far .. read_so_far + amt]);
                    if (read_size == 0) break;
                    read_so_far += read_size;
                }
                if (read_so_far != buffer.len) {
                    return error.UnexpectedEndOfStream;
                }
                value.* = buffer;
            }

            // now that the cache has been initialized, clear the cache in
            // the base object if necessary, because it won't be used anymore.
            switch (delta_state.base_reader.*) {
                .git => |*loose_or_pack| switch (loose_or_pack.*) {
                    .loose => {},
                    .pack => |*pack| switch (pack.internal) {
                        .basic => {},
                        .delta => |*delta| {
                            const base_delta_state = if (delta.state) |*state| state else unreachable;
                            _ = base_delta_state.cache_arena.reset(.free_all);
                            base_delta_state.cache.clearAndFree(allocator);
                        },
                    },
                },
                .xit => {},
            }
        }

        pub fn deinit(self: *PackObjectReader(repo_kind, repo_opts), io: std.Io, allocator: std.mem.Allocator) void {
            self.stream.deinit();
            switch (self.internal) {
                .basic => {},
                .delta => |*delta| {
                    if (delta.state) |*state| {
                        state.base_reader.deinit(io, allocator);
                        allocator.destroy(state.base_reader);
                        state.chunks.deinit(allocator);
                        state.cache.deinit(allocator);
                        state.cache_arena.deinit();
                        allocator.destroy(state.cache_arena);
                    }
                },
            }
        }

        pub fn header(self: PackObjectReader(repo_kind, repo_opts)) obj.ObjectHeader {
            return switch (self.internal) {
                .basic => self.internal.basic.header,
                .delta => |delta| if (delta.state) |delta_state| .{
                    .kind = delta_state.base_reader.header().kind,
                    .size = delta_state.recon_size,
                } else unreachable,
            };
        }

        pub fn reset(self: *PackObjectReader(repo_kind, repo_opts)) !void {
            try self.stream.reset();
            self.relative_position = 0;

            switch (self.internal) {
                .basic => {},
                .delta => |*delta| if (delta.state) |*state| {
                    state.chunk_index = 0;
                    state.chunk_position = 0;
                    state.real_position = 0;
                    try state.base_reader.reset();
                },
            }
        }

        pub fn read(self: *PackObjectReader(repo_kind, repo_opts), dest: []u8) !usize {
            switch (self.internal) {
                .basic => {
                    if (self.size < self.relative_position) return error.EndOfStream;
                    const size = try self.stream.read(dest[0..@min(dest.len, self.size - self.relative_position)]);
                    self.relative_position += size;
                    return size;
                },
                .delta => |*delta| {
                    const delta_state = if (delta.state) |*state| state else unreachable;
                    var bytes_read: usize = 0;
                    while (bytes_read < dest.len) {
                        if (delta_state.chunk_index == delta_state.chunks.items.len) {
                            break;
                        }
                        const delta_chunk = delta_state.chunks.items[delta_state.chunk_index];
                        var dest_slice = dest[bytes_read..];
                        const bytes_to_read = @min(delta_chunk.size - delta_state.chunk_position, dest_slice.len);
                        switch (delta_chunk.kind) {
                            .add_new => {
                                const offset = delta_chunk.offset + delta_state.chunk_position;
                                if (delta_state.cache.get(delta_chunk)) |buffer| {
                                    @memcpy(dest_slice[0..bytes_to_read], buffer[delta_state.chunk_position .. delta_state.chunk_position + bytes_to_read]);
                                    bytes_read += bytes_to_read;
                                    delta_state.chunk_position += bytes_to_read;
                                    delta_state.real_position += bytes_to_read;
                                } else {
                                    if (self.relative_position > offset) {
                                        try self.stream.reset();
                                        self.relative_position = 0;
                                    }
                                    if (self.relative_position < offset) {
                                        const bytes_to_skip = offset - self.relative_position;
                                        try self.stream.skipBytes(bytes_to_skip);
                                        self.relative_position += bytes_to_skip;
                                    }
                                    const size = try self.stream.read(dest_slice[0..bytes_to_read]);
                                    // TODO: in rare cases this is not true....why?
                                    //if (size != bytes_to_read) return error.UnexpectedEndOfStream;
                                    if (size == 0) return error.UnexpectedEndOfStream;
                                    self.relative_position += size;
                                    bytes_read += size;
                                    delta_state.chunk_position += size;
                                    delta_state.real_position += size;
                                }
                            },
                            .copy_from_base => {
                                const buffer = delta_state.cache.get(delta_chunk) orelse return error.InvalidDeltaCache;
                                @memcpy(dest_slice[0..bytes_to_read], buffer[delta_state.chunk_position .. delta_state.chunk_position + bytes_to_read]);
                                bytes_read += bytes_to_read;
                                delta_state.chunk_position += bytes_to_read;
                                delta_state.real_position += bytes_to_read;
                            },
                        }
                        if (delta_state.chunk_position == delta_chunk.size) {
                            delta_state.chunk_index += 1;
                            delta_state.chunk_position = 0;
                        }
                    }
                    return bytes_read;
                },
            }
        }

        pub fn skipBytes(self: *PackObjectReader(repo_kind, repo_opts), num_bytes: u64) !void {
            var buf: [512]u8 = @splat(0);
            var remaining = num_bytes;
            while (remaining > 0) {
                const max_size = @min(remaining, buf.len);
                const size = try self.read(buf[0..max_size]);
                if (size == 0) return error.UnexpectedEndOfStream;
                remaining -= size;
            }
        }
    };
}

pub fn LooseOrPackObjectReader(comptime repo_kind: rp.RepoKind, comptime repo_opts: rp.RepoOpts(repo_kind)) type {
    return union(enum) {
        loose: struct {
            io: std.Io,
            file: std.Io.File,
            file_reader: *std.Io.File.Reader,
            file_reader_buffer: []u8,
            zlib_stream: *std.compress.flate.Decompress,
            zlib_stream_buffer: []u8,
            header: obj.ObjectHeader,
        },
        pack: PackObjectReader(repo_kind, repo_opts),

        pub fn init(
            state: rp.Repo(repo_kind, repo_opts).State(.read_only),
            io: std.Io,
            allocator: std.mem.Allocator,
            oid_hex: *const [hash.hexLen(repo_opts.hash)]u8,
        ) !LooseOrPackObjectReader(repo_kind, repo_opts) {
            // open the objects dir
            var objects_dir = try state.core.repo_dir.openDir(io, "objects", .{});
            defer objects_dir.close(io);

            // open the object file
            var path_buf: [hash.hexLen(repo_opts.hash) + 1]u8 = @splat(0);
            const path = try std.mem.print(&path_buf, "{s}/{s}", .{ oid_hex[0..2], oid_hex[2..] });
            var object_file = objects_dir.openFile(io, path, .{ .mode = .read_only }) catch |err| switch (err) {
                error.FileNotFound => return .{
                    .pack = try PackObjectReader(repo_kind, repo_opts).init(io, allocator, state, oid_hex),
                },
                else => |e| return e,
            };
            errdefer object_file.close(io);

            const reader_buffer = try allocator.alloc(u8, repo_opts.buffer_size);
            errdefer allocator.free(reader_buffer);

            const reader = try allocator.create(std.Io.File.Reader);
            errdefer allocator.destroy(reader);
            reader.* = object_file.reader(io, reader_buffer);

            const zlib_stream_buffer = try allocator.alloc(u8, std.compress.flate.max_window_len);
            errdefer allocator.free(zlib_stream_buffer);

            const zlib_stream = try allocator.create(std.compress.flate.Decompress);
            errdefer allocator.destroy(zlib_stream);
            zlib_stream.* = .init(&reader.interface, .zlib, zlib_stream_buffer);

            return .{
                .loose = .{
                    .io = io,
                    .file = object_file,
                    .file_reader = reader,
                    .file_reader_buffer = reader_buffer,
                    .zlib_stream = zlib_stream,
                    .zlib_stream_buffer = zlib_stream_buffer,
                    .header = try obj.ObjectHeader.read(&zlib_stream.reader),
                },
            };
        }

        pub fn deinit(self: *LooseOrPackObjectReader(repo_kind, repo_opts), io: std.Io, allocator: std.mem.Allocator) void {
            switch (self.*) {
                .loose => |*loose| {
                    loose.file.close(io);
                    allocator.destroy(loose.file_reader);
                    allocator.destroy(loose.zlib_stream);
                    allocator.free(loose.file_reader_buffer);
                    allocator.free(loose.zlib_stream_buffer);
                },
                .pack => |*pack| pack.deinit(io, allocator),
            }
        }

        pub fn header(self: LooseOrPackObjectReader(repo_kind, repo_opts)) obj.ObjectHeader {
            return switch (self) {
                .loose => |loose| loose.header,
                .pack => |pack| pack.header(),
            };
        }

        pub fn reset(self: *LooseOrPackObjectReader(repo_kind, repo_opts)) !void {
            switch (self.*) {
                .loose => |*loose| {
                    loose.file_reader.* = loose.file.reader(loose.io, loose.file_reader_buffer);
                    try loose.file_reader.seekTo(0);
                    loose.zlib_stream.* = .init(&loose.file_reader.interface, .zlib, loose.zlib_stream_buffer);
                    _ = try loose.zlib_stream.reader.discardDelimiterInclusive(0);
                },
                .pack => |*pack| try pack.reset(),
            }
        }

        pub fn read(self: *LooseOrPackObjectReader(repo_kind, repo_opts), dest: []u8) !usize {
            switch (self.*) {
                .loose => |*loose| return try loose.zlib_stream.reader.readSliceShort(dest),
                .pack => |*pack| return try pack.read(dest),
            }
        }

        pub fn skipBytes(self: *LooseOrPackObjectReader(repo_kind, repo_opts), num_bytes: u64) !void {
            switch (self.*) {
                .loose => |*loose| try loose.zlib_stream.reader.discardAll64(num_bytes),
                .pack => |*pack| try pack.skipBytes(num_bytes),
            }
        }
    };
}

// the base object is indexed in blocks of this size when creating a delta.
// smaller finds more matches but makes the index bigger; git uses 16.
const delta_block_size = 16;

fn deltaBlockHash(block: *const [delta_block_size]u8) u64 {
    return std.hash.Wyhash.hash(0, block);
}

// append a size in the little endian variable length format used by
// the header of a delta object
fn writeDeltaSizeVarint(delta: *std.ArrayList(u8), allocator: std.mem.Allocator, value: u64) !void {
    var remaining = value;
    while (true) {
        const next_byte: packed struct {
            value: u7,
            extra: bool,
        } = .{
            .value = @truncate(remaining),
            .extra = (remaining >> 7) != 0,
        };
        try delta.append(allocator, @bitCast(next_byte));
        remaining >>= 7;
        if (remaining == 0) break;
    }
}

// append an "add new data" instruction: one length byte (1 to 127,
// high bit clear) followed by the literal bytes
fn writeInsertCommand(delta: *std.ArrayList(u8), allocator: std.mem.Allocator, bytes: []const u8) !void {
    if (bytes.len == 0) return;
    try delta.append(allocator, @intCast(bytes.len));
    try delta.appendSlice(allocator, bytes);
}

// append a "copy from base" instruction: a command byte whose high bit is
// set and whose low bits say which of the 4 offset bytes and 3 size bytes
// follow (zero bytes are omitted). a size of 0x10000 is encoded with no
// size bytes at all, since decoders treat a size of zero as 0x10000.
fn writeCopyCommand(delta: *std.ArrayList(u8), allocator: std.mem.Allocator, offset: usize, size: usize) !void {
    var vals: [7]u8 = @splat(0);
    std.mem.writeInt(u32, vals[0..4], @intCast(offset), .little);
    std.mem.writeInt(u24, vals[4..], if (size == 0x10000) 0 else @intCast(size), .little);

    var mask: u7 = 0;
    for (vals, 0..) |val, i| {
        if (val != 0) {
            mask |= @as(u7, 1) << @intCast(i);
        }
    }

    const cmd: packed struct {
        value: u7,
        high_bit: u1,
    } = .{
        .value = mask,
        .high_bit = 1,
    };
    try delta.append(allocator, @bitCast(cmd));

    for (vals) |val| {
        if (val != 0) {
            try delta.append(allocator, val);
        }
    }
}

/// try to create a delta object that reconstructs `target` from `base`,
/// in the format described in https://git-scm.com/docs/pack-format
/// (and decoded by PackObjectReader above). returns null if no delta
/// smaller than `max_size` could be produced.
pub fn createDelta(allocator: std.mem.Allocator, base: []const u8, target: []const u8, max_size: usize) !?[]u8 {
    var delta: std.ArrayList(u8) = .empty;
    defer delta.deinit(allocator);

    // the header contains the sizes of the base and reconstructed objects
    try writeDeltaSizeVarint(&delta, allocator, base.len);
    try writeDeltaSizeVarint(&delta, allocator, target.len);

    // index the base in fixed-size blocks. when multiple blocks have the
    // same hash, the first one wins.
    var block_index = std.AutoHashMap(u64, u32).init(allocator);
    defer block_index.deinit();
    if (base.len >= delta_block_size) {
        try block_index.ensureTotalCapacity(@intCast(base.len / delta_block_size + 1));
        var i: usize = 0;
        while (i + delta_block_size <= base.len) : (i += delta_block_size) {
            const entry = block_index.getOrPutAssumeCapacity(deltaBlockHash(base[i..][0..delta_block_size]));
            if (!entry.found_existing) {
                entry.value_ptr.* = @intCast(i);
            }
        }
    }

    var insert_buffer: [127]u8 = @splat(0);
    var insert_len: usize = 0;

    var pos: usize = 0;
    while (pos < target.len) {
        // find a match in the base for the bytes at the current position
        var match_offset: usize = 0;
        var match_len: usize = 0;
        if (pos + delta_block_size <= target.len) {
            if (block_index.get(deltaBlockHash(target[pos..][0..delta_block_size]))) |base_offset_u32| {
                var base_offset: usize = base_offset_u32;
                var len: usize = 0;
                while (base_offset + len < base.len and pos + len < target.len and
                    base[base_offset + len] == target[pos + len])
                {
                    len += 1;
                }
                // the hash could have collided, so only accept the match if
                // a full block actually compared equal
                if (len >= delta_block_size) {
                    // extend the match backward through pending insert bytes
                    while (base_offset > 0 and insert_len > 0 and
                        base[base_offset - 1] == target[pos - 1])
                    {
                        base_offset -= 1;
                        pos -= 1;
                        len += 1;
                        insert_len -= 1;
                    }
                    match_offset = base_offset;
                    match_len = len;
                }
            }
        }

        if (match_len == 0) {
            insert_buffer[insert_len] = target[pos];
            insert_len += 1;
            pos += 1;
            if (insert_len == insert_buffer.len) {
                try writeInsertCommand(&delta, allocator, insert_buffer[0..insert_len]);
                insert_len = 0;
            }
        } else {
            try writeInsertCommand(&delta, allocator, insert_buffer[0..insert_len]);
            insert_len = 0;
            // long matches are split because a single copy instruction
            // can cover at most 0x10000 bytes
            var remaining = match_len;
            var offset = match_offset;
            while (remaining > 0) {
                const size = @min(remaining, 0x10000);
                try writeCopyCommand(&delta, allocator, offset, size);
                offset += size;
                remaining -= size;
            }
            pos += match_len;
        }

        if (delta.items.len + insert_len >= max_size) {
            return null;
        }
    }
    try writeInsertCommand(&delta, allocator, insert_buffer[0..insert_len]);

    if (delta.items.len >= max_size) {
        return null;
    }
    return try delta.toOwnedSlice(allocator);
}

/// a ref update can require a pack even when the receiver already has every object.
pub fn emptyPack(comptime hash_kind: hash.HashKind) [12 + hash.byteLen(hash_kind)]u8 {
    var bytes: [12 + hash.byteLen(hash_kind)]u8 = undefined;
    @memcpy(bytes[0..12], "PACK\x00\x00\x00\x02\x00\x00\x00\x00");
    hash.Hasher(hash_kind).hash(bytes[0..12], bytes[12..], .{});
    return bytes;
}

pub fn PackWriter(comptime repo_kind: rp.RepoKind, comptime repo_opts: rp.RepoOpts(repo_kind)) type {
    return struct {
        allocator: std.mem.Allocator,
        io: std.Io,
        core: *rp.Repo(repo_kind, repo_opts).Core,
        moment: rp.Repo(repo_kind, repo_opts).Moment(.read_only),
        temp: *Temp,
        entries: TempDB.SortedSet(.read_only),
        entry_count: u64,
        deltas: TempDB.HashMap(.read_only),
        entry_index: u64,
        // the size the current entry's header announced, and how many bytes
        // of its data have gone into the compressor so far
        entry_size: u64,
        entry_bytes: u64,
        // where the current entry's data is streamed from: a reader over the
        // object store for full objects, or the entry's delta instructions
        source: union(enum) {
            none,
            object_reader: obj.ObjectReader(repo_kind, repo_opts),
            delta: struct {
                bytes: []const u8,
                reader: std.Io.Reader,
            },
        },
        out_bytes: std.Io.Writer.Allocating,
        out_index: usize,
        stream_buffer: [std.compress.flate.max_window_len]u8,
        hasher: hash.Hasher(repo_opts.hash),
        mode: union(enum) {
            header,
            object: struct {
                stream: ?std.compress.flate.Compress,
            },
            footer,
            finished,
        },

        const TempDB = obj.ObjectIterator(repo_kind, repo_opts).TempDB;

        // the temporary database the pack is written from. it's on the heap
        // because cursors into the database point at it.
        const Temp = struct {
            file: std.Io.File,
            buffer: std.Io.Writer.Allocating,
            db: TempDB,
        };

        const Entry = struct {
            oid: [hash.byteLen(repo_opts.hash)]u8,
            kind: obj.ObjectKind,
            size: u64,
        };

        // an entry's key is its kind, the hash of the name it was found under,
        // its size subtracted from the max, and its oid. so the entries sort
        // similar objects near each other, largest first (deltas from a larger
        // base tend to be smaller).
        const entry_key_len = 1 + 4 + 8 + hash.byteLen(repo_opts.hash);

        fn reportProgress(io: std.Io, progress_ctx_maybe: ?repo_opts.ProgressCtx, event: rp.ProgressEvent) !void {
            if (repo_opts.ProgressCtx == void) return;
            const progress_ctx = progress_ctx_maybe orelse return;
            try progress_ctx.run(io, event);
        }

        pub fn init(
            allocator: std.mem.Allocator,
            state: rp.Repo(repo_kind, repo_opts).State(.read_only),
            io: std.Io,
            includes: []const [hash.hexLen(repo_opts.hash)]u8,
            excludes: []const [hash.hexLen(repo_opts.hash)]u8,
            // in a shallow fetch, the commits whose parents the client doesn't have
            shallows: ?*const std.AutoHashMap([hash.hexLen(repo_opts.hash)]u8, void),
            progress_ctx_maybe: ?repo_opts.ProgressCtx,
            // set when a client is waiting for the pack
            keepalive_maybe: ?*pkt.Keepalive,
        ) !?PackWriter(repo_kind, repo_opts) {
            var self = PackWriter(repo_kind, repo_opts){
                .allocator = allocator,
                .io = io,
                .core = state.core,
                .moment = state.extra.moment.*,
                .temp = try createTemp(state, io, allocator),
                .entries = undefined,
                .entry_count = 0,
                .deltas = undefined,
                .entry_index = 0,
                .entry_size = 0,
                .entry_bytes = 0,
                .source = .none,
                .out_bytes = .init(allocator),
                .out_index = 0,
                .stream_buffer = @splat(0),
                .hasher = hash.Hasher(repo_opts.hash).init(.{}),
                .mode = .header,
            };
            errdefer self.deinit();

            const Ctx = struct {
                pack_writer: *PackWriter(repo_kind, repo_opts),
                includes: []const [hash.hexLen(repo_opts.hash)]u8,
                excludes: []const [hash.hexLen(repo_opts.hash)]u8,
                shallows: ?*const std.AutoHashMap([hash.hexLen(repo_opts.hash)]u8, void),
                progress_ctx_maybe: ?repo_opts.ProgressCtx,
                keepalive_maybe: ?*pkt.Keepalive,

                pub fn run(ctx: @This(), cursor: *TempDB.Cursor(.read_write)) !void {
                    const pack_writer = ctx.pack_writer;
                    const map = try TempDB.HashMap(.read_write).init(cursor.*);
                    const entry_set = try TempDB.SortedSet(.read_write).init(try map.putCursor(hash.hashInt(repo_opts.hash, "entries")));
                    const delta_map = try TempDB.HashMap(.read_write).init(try map.putCursor(hash.hashInt(repo_opts.hash, "deltas")));
                    const exclude_set = try TempDB.HashSet(.read_write).init(try map.putCursor(hash.hashInt(repo_opts.hash, "excludes")));

                    const read_state = rp.Repo(repo_kind, repo_opts).State(.read_only){ .core = pack_writer.core, .extra = .{ .moment = &pack_writer.moment } };
                    var obj_iter = try obj.ObjectIterator(repo_kind, repo_opts).initTemp(read_state, pack_writer.io, pack_writer.allocator, .{ .kind = .all }, exclude_set);
                    defer obj_iter.deinit();
                    obj_iter.shallows = ctx.shallows;

                    if (ctx.excludes.len > 0) {
                        var history = HistoryWalk{
                            .state = read_state,
                            .io = pack_writer.io,
                            .allocator = pack_writer.allocator,
                            .obj_iter = &obj_iter,
                            .wanted = try TempDB.HashSet(.read_write).init(try map.putCursor(hash.hashInt(repo_opts.hash, "wanted"))),
                        };
                        defer history.deinit();
                        try history.run(ctx.includes, ctx.excludes, ctx.keepalive_maybe);
                    }

                    for (ctx.excludes) |*oid| {
                        try obj_iter.exclude(oid);
                    }

                    for (ctx.includes) |*oid| {
                        try obj_iter.include(oid);
                    }

                    // the walk is what decides how many objects there are, so it can
                    // only report what it has reached
                    try reportProgress(pack_writer.io, ctx.progress_ctx_maybe, .{ .start = .{ .kind = .enumerating_object, .estimated_total_items = 0 } });
                    while (try obj_iter.next(pack_writer.allocator)) |object| {
                        defer object.deinit();
                        try reportProgress(pack_writer.io, ctx.progress_ctx_maybe, .{ .complete_one = .enumerating_object });
                        if (ctx.keepalive_maybe) |keepalive| try keepalive.tick(pack_writer.io);
                        const kind: obj.ObjectKind = object.content;
                        var key: [entry_key_len]u8 = undefined;
                        key[0] = @backingInt(kind);
                        std.mem.writeInt(u32, key[1..5], obj_iter.name_hash, .big);
                        std.mem.writeInt(u64, key[5..13], std.math.maxInt(u64) - object.len, .big);
                        _ = try std.fmt.hexToBytes(key[13..], &object.oid);
                        try entry_set.put(&key);
                    }

                    try reportProgress(pack_writer.io, ctx.progress_ctx_maybe, .{ .end = .enumerating_object });

                    pack_writer.entries = entry_set.readOnly();
                    pack_writer.entry_count = try entry_set.count();
                    try pack_writer.findDeltas(delta_map, ctx.progress_ctx_maybe, ctx.keepalive_maybe);
                }
            };
            try self.temp.db.runContext(Ctx{
                .pack_writer = &self,
                .includes = includes,
                .excludes = excludes,
                .shallows = shallows,
                .progress_ctx_maybe = progress_ctx_maybe,
                .keepalive_maybe = keepalive_maybe,
            });

            if (self.entry_count == 0) {
                self.deinit();
                return null;
            }

            // the cursors made in the transaction are reopened from the committed root
            const map = try TempDB.HashMap(.read_only).init(self.temp.db.rootCursor().readOnly());
            self.entries = try TempDB.SortedSet(.read_only).init(try map.getCursor(hash.hashInt(repo_opts.hash, "entries")) orelse return error.EntriesNotFound);
            self.deltas = try TempDB.HashMap(.read_only).init(try map.getCursor(hash.hashInt(repo_opts.hash, "deltas")) orelse return error.DeltasNotFound);

            _ = try self.out_bytes.writer.write("PACK");
            try self.out_bytes.writer.writeInt(u32, 2, .big); // version
            try self.out_bytes.writer.writeInt(u32, @intCast(self.entry_count), .big);

            try self.writeEntryHeader();

            return self;
        }

        pub fn deinit(self: *PackWriter(repo_kind, repo_opts)) void {
            switch (self.source) {
                .object_reader => |*object_reader| object_reader.deinit(),
                .delta => |delta| self.allocator.free(delta.bytes),
                .none => {},
            }
            self.out_bytes.deinit();
            self.temp.buffer.deinit();
            self.temp.file.close(self.io);
            self.allocator.destroy(self.temp);
        }

        // excludes the commits the other side already has, as far back as the
        // wanted commits could run into them. both histories are walked together,
        // newest first, so the walk ends soon after they meet and not at the
        // root. if a commit is dated before its parent, it can end too early,
        // which only makes the pack bigger than it needs to be.
        const HistoryWalk = struct {
            state: rp.Repo(repo_kind, repo_opts).State(.read_only),
            io: std.Io,
            allocator: std.mem.Allocator,
            // a held commit is excluded here when it is queued
            obj_iter: *obj.ObjectIterator(repo_kind, repo_opts),
            // every wanted commit that has been queued
            wanted: TempDB.HashSet(.read_write),
            queue: std.PriorityQueue(Commit, void, Commit.compare) = .empty,
            // how many of the queued commits are wanted
            wanted_count: usize = 0,

            const Oid = [hash.hexLen(repo_opts.hash)]u8;

            const Commit = struct {
                oid: Oid,
                tree: Oid,
                parents: []const Oid,
                timestamp: u64,
                held: bool,

                // at the same time, held commits go first, so a shared
                // ancestor is excluded before the wanted side gets to it
                fn compare(_: void, a: Commit, b: Commit) std.math.Order {
                    if (a.timestamp != b.timestamp) return std.math.order(b.timestamp, a.timestamp);
                    return std.math.order(@intFromBool(b.held), @intFromBool(a.held));
                }
            };

            fn deinit(self: *HistoryWalk) void {
                for (self.queue.items) |commit| self.allocator.free(commit.parents);
                self.queue.deinit(self.allocator);
            }

            fn run(self: *HistoryWalk, includes: []const Oid, excludes: []const Oid, keepalive_maybe: ?*pkt.Keepalive) !void {
                for (excludes) |oid| try self.add(oid, true);
                for (includes) |oid| try self.add(oid, false);

                while (self.wanted_count > 0) {
                    const commit = self.queue.pop() orelse unreachable;
                    defer self.allocator.free(commit.parents);
                    if (keepalive_maybe) |keepalive| try keepalive.tick(self.io);

                    if (!commit.held) {
                        self.wanted_count -= 1;
                        if (try self.obj_iter.isExcluded(&commit.oid)) {
                            // the wanted history starts here, so what this
                            // commit contains is what it most likely shares
                            try self.obj_iter.exclude(&commit.tree);
                            continue;
                        }
                    }
                    for (commit.parents) |parent_oid| try self.add(parent_oid, commit.held);
                }
            }

            fn add(self: *HistoryWalk, start_oid: Oid, held: bool) !void {
                var oid = start_oid;
                while (true) {
                    if (held) {
                        if (try self.obj_iter.isExcluded(&oid)) return;
                        try self.obj_iter.putExcluded(&oid);
                    } else {
                        const key = try hash.hexToInt(repo_opts.hash, &oid);
                        if (try self.wanted.getSlot(key) != null) return;
                        try self.wanted.put(key, .{ .uint = 1 });
                    }

                    var object = obj.Object(repo_kind, repo_opts).init(self.state, self.io, self.allocator, &oid) catch |err| switch (err) {
                        // a git repo that is itself shallow doesn't have every parent
                        error.ObjectNotFound => return,
                        else => |e| return e,
                    };
                    defer object.deinit();
                    switch (object.content) {
                        .blob, .tree => return,
                        .tag => |tag| oid = tag.target,
                        .commit => |commit| {
                            // the other side doesn't have a shallow commit's parents
                            const is_shallow = if (self.obj_iter.shallows) |shallows| shallows.contains(oid) else false;
                            const parents = try self.allocator.dupe(Oid, if (is_shallow) &.{} else commit.metadata.parent_oids orelse &.{});
                            errdefer self.allocator.free(parents);
                            try self.queue.push(self.allocator, .{
                                .oid = oid,
                                .tree = commit.tree,
                                .parents = parents,
                                .timestamp = commit.metadata.timestamp,
                                .held = held,
                            });
                            if (!held) self.wanted_count += 1;
                            return;
                        },
                    }
                }
            }
        };

        fn createTemp(
            state: rp.Repo(repo_kind, repo_opts).State(.read_only),
            io: std.Io,
            allocator: std.mem.Allocator,
        ) !*Temp {
            const temp = try allocator.create(Temp);
            errdefer allocator.destroy(temp);

            temp.file = try fs.createTempFile(io, state.core.repo_dir, state.core.temp_path);
            errdefer temp.file.close(io);

            temp.buffer = .init(allocator);
            errdefer temp.buffer.deinit();
            temp.db = try TempDB.init(io, .{ .file = temp.file, .buffer = &temp.buffer, .fsync = false });

            return temp;
        }

        fn getEntry(self: *PackWriter(repo_kind, repo_opts), index: u64) !Entry {
            const kv_pair = try self.entries.getIndexKeyValuePair(index) orelse return error.EntryNotFound;
            var key: [entry_key_len]u8 = undefined;
            if ((try kv_pair.key_cursor.readBytes(&key)).len != entry_key_len) return error.InvalidEntryKey;
            return .{
                .oid = key[13..].*,
                .kind = std.enums.fromInt(obj.ObjectKind, key[0]) orelse return error.InvalidEnumTag,
                .size = std.math.maxInt(u64) - std.mem.readInt(u64, key[5..13], .big),
            };
        }

        // slide a window over the sorted entries, trying to represent each
        // one as a delta against a nearby earlier entry
        fn findDeltas(self: *PackWriter(repo_kind, repo_opts), delta_map: TempDB.HashMap(.read_write), progress_ctx_maybe: ?repo_opts.ProgressCtx, keepalive_maybe: ?*pkt.Keepalive) !void {
            const window_size = repo_opts.delta_window_size;
            if (window_size == 0 or self.entry_count < 2) return;

            const state = rp.Repo(repo_kind, repo_opts).State(.read_only){ .core = self.core, .extra = .{ .moment = &self.moment } };

            const WindowEntry = struct {
                oid: [hash.byteLen(repo_opts.hash)]u8,
                kind: obj.ObjectKind,
                // delta chain length (zero for full objects)
                depth: usize,
                bytes: []u8,
            };
            var window: std.ArrayList(WindowEntry) = .empty;
            defer {
                for (window.items) |window_entry| {
                    self.allocator.free(window_entry.bytes);
                }
                window.deinit(self.allocator);
            }

            // an entry is counted as it is reached, so the ones too big to
            // delta move the bar too
            try reportProgress(self.io, progress_ctx_maybe, .{ .start = .{ .kind = .compressing_object, .estimated_total_items = @intCast(self.entry_count) } });
            defer reportProgress(self.io, progress_ctx_maybe, .{ .end = .compressing_object }) catch {};

            for (0..self.entry_count) |i| {
                try reportProgress(self.io, progress_ctx_maybe, .{ .complete_one = .compressing_object });
                if (keepalive_maybe) |keepalive| try keepalive.tick(self.io);
                const entry = try self.getEntry(i);
                if (entry.size == 0 or entry.size > repo_opts.delta_big_file_threshold) continue;

                // read the whole object into memory
                const target = try self.allocator.alloc(u8, @intCast(entry.size));
                errdefer self.allocator.free(target);
                {
                    const oid_hex = std.fmt.bytesToHex(entry.oid, .lower);
                    var object_reader = try obj.ObjectReader(repo_kind, repo_opts).init(state, self.io, self.allocator, &oid_hex);
                    defer object_reader.deinit();
                    try object_reader.interface.readSliceAll(target);
                }

                // try a delta against each window entry, newest first,
                // keeping the smallest result
                var best_bytes: ?[]u8 = null;
                defer if (best_bytes) |bytes| self.allocator.free(bytes);
                var best_base: [hash.byteLen(repo_opts.hash)]u8 = undefined;
                var depth: usize = 0;

                var window_i = window.items.len;
                while (window_i > 0) {
                    window_i -= 1;
                    const candidate = window.items[window_i];
                    if (candidate.kind != entry.kind) continue;
                    if (candidate.depth + 1 > repo_opts.delta_max_depth) continue;

                    // a delta is only worth using if it's less than half the
                    // object's size, and only worth keeping if it beats the best
                    const max_size: usize = if (best_bytes) |bytes| bytes.len else @intCast(entry.size / 2);
                    if (max_size == 0) break;

                    // like git, skip a base the target outgrows by the whole budget,
                    // or one so much bigger that indexing it isn't worth it
                    if (target.len > candidate.bytes.len and target.len - candidate.bytes.len >= max_size) continue;
                    if (target.len < candidate.bytes.len / 32) continue;

                    if (try createDelta(self.allocator, candidate.bytes, target, max_size)) |delta_bytes| {
                        if (best_bytes) |bytes| self.allocator.free(bytes);
                        best_bytes = delta_bytes;
                        best_base = candidate.oid;
                        depth = candidate.depth + 1;
                    }
                }

                // the base's oid, then the delta instructions
                if (best_bytes) |delta_bytes| {
                    var delta_cursor = try delta_map.putCursor(i);
                    var delta_writer = try delta_cursor.writer(&.{});
                    try delta_writer.interface.writeAll(&best_base);
                    try delta_writer.interface.writeAll(delta_bytes);
                    try delta_writer.finish();
                }

                // add this object to the window (even if it became a delta,
                // it can still be the base of later entries)
                if (window.items.len == window_size) {
                    const oldest = window.orderedRemove(0);
                    self.allocator.free(oldest.bytes);
                }
                try window.append(self.allocator, .{ .oid = entry.oid, .kind = entry.kind, .depth = depth, .bytes = target });
            }
        }

        pub fn read(self: *PackWriter(repo_kind, repo_opts), buffer: []u8) !usize {
            var size: usize = 0;
            while (size < buffer.len and .finished != self.mode) {
                size += try self.readStep(buffer[size..]);
            }
            return size;
        }

        fn readStep(self: *PackWriter(repo_kind, repo_opts), buffer: []u8) !usize {
            switch (self.mode) {
                .header => {
                    const size = @min(self.out_bytes.written().len - self.out_index, buffer.len);
                    @memcpy(buffer[0..size], self.out_bytes.written()[self.out_index .. self.out_index + size]);
                    self.hasher.update(buffer[0..size]);
                    if (size < buffer.len) {
                        self.out_bytes.deinit();
                        self.out_bytes = try .initCapacity(self.allocator, repo_opts.buffer_size);
                        self.out_index = 0;
                        self.mode = .{
                            .object = .{
                                .stream = try .init(&self.out_bytes.writer, &self.stream_buffer, .zlib, .default),
                            },
                        };
                    } else {
                        self.out_index += size;
                    }
                    return size;
                },
                .object => |*o| {
                    if (self.out_index < self.out_bytes.written().len) {
                        const size = @min(self.out_bytes.written().len - self.out_index, buffer.len);
                        @memcpy(buffer[0..size], self.out_bytes.written()[self.out_index .. self.out_index + size]);
                        self.hasher.update(buffer[0..size]);
                        self.out_index += size;
                        return size;
                    } else {
                        // everything in out_bytes has been written, so we can clear it
                        self.out_bytes.deinit();
                        self.out_bytes = try .initCapacity(self.allocator, repo_opts.buffer_size);
                        self.out_index = 0;

                        if (o.stream) |*stream| {
                            // zero bytes doesn't mean the source is done, only that the
                            // compressor took none this time. only EndOfStream ends it.
                            const size_maybe: ?usize = switch (self.source) {
                                .none => unreachable,
                                .object_reader => |*object_reader| object_reader.interface.stream(&stream.writer, .limited(buffer.len)),
                                .delta => |*delta| delta.reader.stream(&stream.writer, .limited(buffer.len)),
                            } catch |err| switch (err) {
                                error.EndOfStream => null,
                                else => |e| return e,
                            };

                            if (size_maybe) |size| {
                                self.entry_bytes += size;
                                // return so we can read out_bytes the next time this fn is called
                                return 0;
                            } else {
                                // a short object would make a pack the client can't read
                                if (self.entry_bytes != self.entry_size) return error.PackEntrySizeMismatch;
                                try stream.finish();
                                o.stream = null;
                                // if finish() added more data to out_bytes,
                                // return so we can read it next time this fn is called
                                if (self.out_index < self.out_bytes.written().len) {
                                    return 0;
                                }
                            }
                        }

                        // there is nothing more to write, so move on to the next object
                        switch (self.source) {
                            .object_reader => |*object_reader| object_reader.deinit(),
                            .delta => |delta| self.allocator.free(delta.bytes),
                            .none => {},
                        }
                        self.source = .none;
                        self.entry_index += 1;
                        if (self.entry_index < self.entry_count) {
                            self.mode = .header;
                            try self.writeEntryHeader();
                        } else {
                            self.mode = .footer;
                            var hash_buffer: [hash.byteLen(repo_opts.hash)]u8 = @splat(0);
                            self.hasher.final(&hash_buffer);
                            try self.out_bytes.writer.writeAll(&hash_buffer);
                        }
                        return 0;
                    }
                },
                .footer => {
                    const size = @min(self.out_bytes.written().len - self.out_index, buffer.len);
                    @memcpy(buffer[0..size], self.out_bytes.written()[self.out_index .. self.out_index + size]);
                    if (size < buffer.len) {
                        self.out_bytes.deinit();
                        self.out_bytes = try .initCapacity(self.allocator, repo_opts.buffer_size);
                        self.out_index = 0;
                        self.mode = .finished;
                    } else {
                        self.out_index += size;
                    }
                    return size;
                },
                .finished => return 0,
            }
        }

        fn writeEntryHeader(self: *PackWriter(repo_kind, repo_opts)) !void {
            const entry = try self.getEntry(self.entry_index);
            const oid_len = hash.byteLen(repo_opts.hash);

            const delta_maybe: ?[]const u8 = if (try self.deltas.getCursor(self.entry_index)) |delta_cursor|
                try delta_cursor.readBytesAlloc(self.allocator, null)
            else
                null;
            errdefer if (delta_maybe) |delta| self.allocator.free(delta);

            const kind: PackObjectKind = if (delta_maybe == null) switch (entry.kind) {
                .blob => .blob,
                .tree => .tree,
                .commit => .commit,
                .tag => .tag,
            } else .ref_delta;
            // for delta entries, the header size field is the size of the
            // delta instructions, not the reconstructed object
            const size: u64 = if (delta_maybe) |delta| delta.len - oid_len else entry.size;
            self.entry_size = size;
            self.entry_bytes = 0;

            const first_size_parts: packed struct {
                low_bits: u4,
                high_bits: u60,
            } = @bitCast(size);

            const obj_header = PackObjectHeader{
                .size = first_size_parts.low_bits,
                .kind = kind,
                .extra = first_size_parts.high_bits > 0,
            };

            try self.out_bytes.writer.writeByte(@bitCast(obj_header));

            // set size of object (little endian variable length format)
            var next_size = first_size_parts.high_bits;
            while (next_size > 0) {
                const size_parts: packed struct {
                    low_bits: u7,
                    high_bits: u53,
                } = @bitCast(next_size);
                const next_byte: packed struct {
                    value: u7,
                    extra: bool,
                } = .{
                    .value = size_parts.low_bits,
                    .extra = size_parts.high_bits > 0,
                };
                try self.out_bytes.writer.writeByte(@bitCast(next_byte));
                next_size = size_parts.high_bits;
            }

            // delta entries name their base object before the compressed data,
            // and then stream the delta instructions
            if (delta_maybe) |delta| {
                try self.out_bytes.writer.writeAll(delta[0..oid_len]);
                self.source = .{ .delta = .{ .bytes = delta, .reader = .fixed(delta[oid_len..]) } };
            } else {
                const state = rp.Repo(repo_kind, repo_opts).State(.read_only){ .core = self.core, .extra = .{ .moment = &self.moment } };
                const oid_hex = std.fmt.bytesToHex(entry.oid, .lower);
                self.source = .{ .object_reader = try obj.ObjectReader(repo_kind, repo_opts).init(state, self.io, self.allocator, &oid_hex) };
            }
        }
    };
}

// search pack index files

fn findOid(
    comptime hash_kind: hash.HashKind,
    io: std.Io,
    idx_file: std.Io.File,
    oid_list_pos: u64,
    index: usize,
) ![hash.byteLen(hash_kind)]u8 {
    var reader_buffer: [hash.byteLen(hash_kind)]u8 = @splat(0);
    var reader = idx_file.reader(io, &reader_buffer);
    const oid_pos = oid_list_pos + (index * hash.byteLen(hash_kind));
    try reader.seekTo(oid_pos);
    return (try reader.interface.takeArray(hash.byteLen(hash_kind))).*;
}

fn findObjectIndex(
    comptime hash_kind: hash.HashKind,
    io: std.Io,
    idx_file: std.Io.File,
    fanout_table: [256]u32,
    oid_list_pos: u64,
    oid_bytes: *const [hash.byteLen(hash_kind)]u8,
) !?usize {
    var left: u32 = 0;
    var right = fanout_table[oid_bytes[0]];

    // binary search for the oid
    while (left < right) {
        const mid = left + ((right - left) / 2);
        const mid_oid_bytes = try findOid(hash_kind, io, idx_file, oid_list_pos, mid);
        if (std.mem.eql(u8, oid_bytes, &mid_oid_bytes)) {
            return mid;
        } else if (std.mem.lessThan(u8, oid_bytes, &mid_oid_bytes)) {
            if (mid == 0) {
                break;
            } else {
                right = mid - 1;
            }
        } else {
            if (left == fanout_table[oid_bytes[0]]) {
                break;
            } else {
                left = mid + 1;
            }
        }
    }

    const right_oid_bytes = try findOid(hash_kind, io, idx_file, oid_list_pos, right);
    if (std.mem.eql(u8, oid_bytes, &right_oid_bytes)) {
        return right;
    }

    return null;
}

fn findOffset(
    comptime hash_kind: hash.HashKind,
    io: std.Io,
    idx_file: std.Io.File,
    fanout_table: [256]u32,
    oid_list_pos: u64,
    index: usize,
) !u64 {
    var reader_buffer: [256]u8 = @splat(0);
    var reader = idx_file.reader(io, &reader_buffer);

    const entry_count = fanout_table[fanout_table.len - 1];
    const crc_size: u64 = 4;
    const offset_size: u64 = 4;
    const crc_list_pos = oid_list_pos + (entry_count * hash.byteLen(hash_kind));
    const offset_list_pos = crc_list_pos + (entry_count * crc_size);
    const offset_pos = offset_list_pos + (index * offset_size);

    try reader.seekTo(offset_pos);
    const offset: packed struct {
        value: u31,
        extra: bool,
    } = @bitCast(try reader.interface.takeInt(u32, .big));
    if (!offset.extra) {
        return offset.value;
    }

    const offset64_size: u64 = 8;
    const offset64_list_pos = offset_list_pos + (entry_count * offset_size);
    const offset64_pos = offset64_list_pos + (offset.value * offset64_size);

    try reader.seekTo(offset64_pos);
    return try reader.interface.takeInt(u64, .big);
}

fn searchPackIndex(
    comptime hash_kind: hash.HashKind,
    io: std.Io,
    idx_file: std.Io.File,
    oid_bytes: *const [hash.byteLen(hash_kind)]u8,
) !?u64 {
    var reader_buffer: [256]u8 = @splat(0);
    var reader = idx_file.reader(io, &reader_buffer);

    const header = try reader.interface.takeArray(4);
    const version = if (!std.mem.eql(u8, &.{ 255, 116, 79, 99 }, header)) 1 else try reader.interface.takeInt(u32, .big);
    if (version != 2) {
        return error.NotImplemented;
    }

    var fanout_table: [256]u32 = @splat(0);
    for (&fanout_table) |*entry| {
        entry.* = try reader.interface.takeInt(u32, .big);
    }
    const oid_list_pos = reader.logicalPos();

    if (try findObjectIndex(hash_kind, io, idx_file, fanout_table, oid_list_pos, oid_bytes)) |index| {
        return try findOffset(hash_kind, io, idx_file, fanout_table, oid_list_pos, index);
    }

    return null;
}

fn PackOffset(comptime hash_kind: hash.HashKind) type {
    return struct {
        pack_id: [hash.hexLen(hash_kind)]u8,
        value: u64,
    };
}

fn searchPackIndexes(
    comptime hash_kind: hash.HashKind,
    io: std.Io,
    pack_dir: std.Io.Dir,
    oid_hex: *const [hash.hexLen(hash_kind)]u8,
) !PackOffset(hash_kind) {
    const oid_bytes = try hash.hexToBytes(hash_kind, oid_hex.*);

    const prefix = "pack-";
    const suffix = ".idx";

    var iter = pack_dir.iterate();
    while (try iter.next(io)) |entry| {
        switch (entry.kind) {
            .file => {
                if (std.mem.startsWith(u8, entry.name, prefix) and std.mem.endsWith(u8, entry.name, suffix)) {
                    const pack_id = entry.name[prefix.len .. entry.name.len - suffix.len];

                    if (pack_id.len == hash.hexLen(hash_kind)) {
                        var idx_file = try pack_dir.openFile(io, entry.name, .{ .mode = .read_only });
                        defer idx_file.close(io);

                        if (try searchPackIndex(hash_kind, io, idx_file, &oid_bytes)) |offset| {
                            return .{
                                .pack_id = pack_id[0..comptime hash.hexLen(hash_kind)].*,
                                .value = offset,
                            };
                        }
                    }
                }
            },
            else => {},
        }
    }

    return error.ObjectNotFound;
}
