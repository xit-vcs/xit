const std = @import("std");
const builtin = @import("builtin");
const hash = @import("./hash.zig");
const obj = @import("./object.zig");
const rf = @import("./ref.zig");
const idx = @import("./index.zig");
const fs = @import("./fs.zig");
const rp = @import("./repo.zig");
const tr = @import("./tree.zig");
const mrg = @import("./merge.zig");
const chunk = @import("./chunk.zig");

pub const IndexStatusKind = enum {
    added,
    not_added,
    not_tracked,
};

pub const StatusKind = union(IndexStatusKind) {
    added: enum {
        created,
        modified,
        deleted,
        conflict,
    },
    not_added: enum {
        modified,
        deleted,
        conflict,
    },
    not_tracked,
};

pub const MergeConflictStatus = struct {
    base: bool,
    target: bool,
    source: bool,
};

pub fn Status(comptime repo_kind: rp.RepoKind, comptime repo_opts: rp.RepoOpts(repo_kind)) type {
    return struct {
        untracked: std.array_hash_map.String(Entry),
        work_dir_modified: std.array_hash_map.String(Entry),
        work_dir_deleted: std.array_hash_map.String(void),
        index_added: std.array_hash_map.String(void),
        index_modified: std.array_hash_map.String(void),
        index_deleted: std.array_hash_map.String(void),
        unresolved_conflicts: std.array_hash_map.String(MergeConflictStatus),
        resolved_conflicts: std.array_hash_map.String(tr.TreeEntry(repo_opts.hash)),
        index: idx.Index(repo_kind, repo_opts),
        head_tree: tr.Tree(repo_kind, repo_opts),
        arena: *std.heap.ArenaAllocator,

        pub const Entry = struct {
            path: []const u8,
            meta: fs.Metadata,
        };

        pub fn init(
            state: rp.Repo(repo_kind, repo_opts).State(.read_only),
            io: std.Io,
            allocator: std.mem.Allocator,
        ) !Status(repo_kind, repo_opts) {
            var untracked = std.array_hash_map.String(Entry){};
            errdefer untracked.deinit(allocator);

            var work_dir_modified = std.array_hash_map.String(Entry){};
            errdefer work_dir_modified.deinit(allocator);

            var work_dir_deleted = std.array_hash_map.String(void){};
            errdefer work_dir_deleted.deinit(allocator);

            var index_added = std.array_hash_map.String(void){};
            errdefer index_added.deinit(allocator);

            var index_modified = std.array_hash_map.String(void){};
            errdefer index_modified.deinit(allocator);

            var index_deleted = std.array_hash_map.String(void){};
            errdefer index_deleted.deinit(allocator);

            var unresolved_conflicts = std.array_hash_map.String(MergeConflictStatus){};
            errdefer unresolved_conflicts.deinit(allocator);

            var resolved_conflicts = std.array_hash_map.String(tr.TreeEntry(repo_opts.hash)){};
            errdefer resolved_conflicts.deinit(allocator);

            const arena = try allocator.create(std.heap.ArenaAllocator);
            arena.* = std.heap.ArenaAllocator.init(allocator);
            errdefer {
                arena.deinit();
                allocator.destroy(arena);
            }

            var index = try idx.Index(repo_kind, repo_opts).init(state, io, allocator);
            errdefer index.deinit();

            var index_bools = try allocator.alloc(bool, index.entries.count());
            defer allocator.free(index_bools);

            _ = try addEntries(io, allocator, arena, &untracked, &work_dir_modified, &index, &index_bools, state.core.work_dir, ".");

            var head_tree = try tr.Tree(repo_kind, repo_opts).init(state, io, allocator, null);
            errdefer head_tree.deinit();

            var merge_source_tree_maybe = if (try mrg.readAnyMergeHead(repo_kind, repo_opts, state, io)) |*merge_source_oid|
                try tr.Tree(repo_kind, repo_opts).init(state, io, allocator, merge_source_oid)
            else
                null;
            defer if (merge_source_tree_maybe) |*merge_source_tree| merge_source_tree.deinit();

            // for each entry in the index
            for (index.entries.keys(), index.entries.values(), 0..) |path, *index_entries_for_path, i| {
                // if it is a non-conflict entry
                if (index_entries_for_path[0]) |index_entry| {
                    if (!index_bools[i]) {
                        try work_dir_deleted.put(allocator, path, {});
                    }

                    if (head_tree.entries.get(path)) |head_entry| {
                        if (!head_entry.eql(.{ .oid = index_entry.oid, .mode = index_entry.mode })) {
                            try index_modified.put(allocator, path, {});
                        } else if (merge_source_tree_maybe) |*merge_source_tree| {
                            // if the head entry is different than the merge source entry,
                            // it was a conflict that has now been resolved.
                            // add the merge source entry to the resolved conflicts so
                            // the entry can be diffed with it in the UI.
                            if (merge_source_tree.entries.get(path)) |merge_source_entry| {
                                if (!head_entry.eql(merge_source_entry)) {
                                    if (!merge_source_entry.eql(.{ .oid = index_entry.oid, .mode = index_entry.mode })) {
                                        try resolved_conflicts.put(allocator, path, merge_source_entry);
                                    }
                                }
                            }
                        }
                    } else {
                        try index_added.put(allocator, index_entry.path, {});
                    }
                }
                // add to conflicts
                else {
                    try unresolved_conflicts.put(allocator, path, .{
                        .base = index_entries_for_path[1] != null,
                        .target = index_entries_for_path[2] != null,
                        .source = index_entries_for_path[3] != null,
                    });
                }
            }

            for (head_tree.entries.keys()) |path| {
                if (!index.entries.contains(path)) {
                    try index_deleted.put(allocator, path, {});
                }
            }

            return Status(repo_kind, repo_opts){
                .untracked = untracked,
                .work_dir_modified = work_dir_modified,
                .work_dir_deleted = work_dir_deleted,
                .index_added = index_added,
                .index_modified = index_modified,
                .index_deleted = index_deleted,
                .unresolved_conflicts = unresolved_conflicts,
                .resolved_conflicts = resolved_conflicts,
                .index = index,
                .head_tree = head_tree,
                .arena = arena,
            };
        }

        pub fn deinit(self: *Status(repo_kind, repo_opts), allocator: std.mem.Allocator) void {
            self.untracked.deinit(allocator);
            self.work_dir_modified.deinit(allocator);
            self.work_dir_deleted.deinit(allocator);
            self.index_added.deinit(allocator);
            self.index_modified.deinit(allocator);
            self.index_deleted.deinit(allocator);
            self.unresolved_conflicts.deinit(allocator);
            self.resolved_conflicts.deinit(allocator);
            self.index.deinit();
            self.head_tree.deinit();
            self.arena.deinit();
            allocator.destroy(self.arena);
        }

        fn addEntries(
            io: std.Io,
            allocator: std.mem.Allocator,
            arena: *std.heap.ArenaAllocator,
            untracked: *std.array_hash_map.String(Status(repo_kind, repo_opts).Entry),
            modified: *std.array_hash_map.String(Status(repo_kind, repo_opts).Entry),
            index: *const idx.Index(repo_kind, repo_opts),
            index_bools: *[]bool,
            work_dir: std.Io.Dir,
            path: []const u8,
        ) !bool {
            const meta = try fs.Metadata.init(io, work_dir, path);
            switch (meta.kind) {
                .file, .sym_link => {
                    if (index.entries.getIndex(path)) |entry_index| {
                        index_bools.*[entry_index] = true;
                        const entries_for_path = index.entries.values()[entry_index];
                        if (entries_for_path[0]) |entry| {
                            if (try indexDiffersFromWorkDir(repo_kind, repo_opts, io, &entry, work_dir, path, meta)) {
                                try modified.put(allocator, path, Status(repo_kind, repo_opts).Entry{ .path = path, .meta = meta });
                            }
                        }
                    } else {
                        try untracked.put(allocator, path, Status(repo_kind, repo_opts).Entry{ .path = path, .meta = meta });
                    }
                    return true;
                },
                .directory => {
                    const is_untracked = !(std.mem.eql(u8, path, ".") or index.children.contains(path) or index.entries.contains(path));

                    var dir = try work_dir.openDir(io, path, .{ .iterate = true });
                    defer dir.close(io);
                    var iter = dir.iterate();

                    var child_untracked: std.ArrayList(Status(repo_kind, repo_opts).Entry) = .empty;
                    defer child_untracked.deinit(allocator);
                    var contains_file = false;

                    while (try iter.next(io)) |entry| {
                        // ignore repo dir
                        const repo_dir_name = switch (repo_kind) {
                            .git => ".git",
                            .xit => ".xit",
                        };
                        if (std.mem.eql(u8, repo_dir_name, entry.name)) {
                            continue;
                        }

                        const subpath = try fs.joinPath(arena.allocator(), &.{ path, entry.name });

                        var grandchild_untracked = std.array_hash_map.String(Status(repo_kind, repo_opts).Entry){};
                        defer grandchild_untracked.deinit(allocator);

                        const is_file = try addEntries(io, allocator, arena, &grandchild_untracked, modified, index, index_bools, work_dir, subpath);
                        contains_file = contains_file or is_file;
                        if (is_file and is_untracked) break; // no need to continue because child_untracked will be discarded anyway

                        try child_untracked.appendSlice(allocator, grandchild_untracked.values());
                    }

                    // add the dir if it isn't tracked and contains a file
                    if (is_untracked) {
                        if (contains_file) {
                            try untracked.put(allocator, path, Status(repo_kind, repo_opts).Entry{ .path = path, .meta = meta });
                        }
                    }
                    // add its children
                    else {
                        for (child_untracked.items) |entry| {
                            try untracked.put(allocator, entry.path, entry);
                        }
                    }

                    return contains_file;
                },
                else => return false,
            }
        }
    };
}

pub const UnaddOptions = struct {
    recursive: bool = false,
};

pub const UntrackOptions = struct {
    force: bool = false,
    recursive: bool = false,
};

pub const RemoveOptions = struct {
    force: bool = false,
    recursive: bool = false,
    update_work_dir: bool = true,
};

pub fn indexDiffersFromWorkDir(
    comptime repo_kind: rp.RepoKind,
    comptime repo_opts: rp.RepoOpts(repo_kind),
    io: std.Io,
    entry: *const idx.Index(repo_kind, repo_opts).Entry,
    parent_dir: std.Io.Dir,
    path: []const u8,
    meta: fs.Metadata,
) !bool {
    if (meta.size != entry.file_size or !meta.mode.eql(entry.mode)) {
        return true;
    } else {
        switch (meta.kind) {
            .file => {
                if (!meta.times.eql(.{
                    .ctime_secs = entry.ctime_secs,
                    .ctime_nsecs = entry.ctime_nsecs,
                    .mtime_secs = entry.mtime_secs,
                    .mtime_nsecs = entry.mtime_nsecs,
                })) {
                    const file = try parent_dir.openFile(io, path, .{ .mode = .read_only });
                    defer file.close(io);

                    // create blob header
                    var header_buffer: [256]u8 = @splat(0); // should be plenty of space
                    const header = try std.mem.print(&header_buffer, "blob {}\x00", .{meta.size});

                    var reader_buffer: [repo_opts.file_buffer_size]u8 = undefined;
                    var reader = file.reader(io, &reader_buffer);

                    var oid: [hash.byteLen(repo_opts.hash)]u8 = @splat(0);
                    try hash.hashReader(repo_opts.hash, repo_opts.read_size, &reader.interface, header, &oid);
                    if (!std.mem.eql(u8, &entry.oid, &oid)) {
                        return true;
                    }
                }
            },
            .sym_link => {
                // get the target path
                var target_path_buffer: [std.Io.Dir.max_path_bytes]u8 = @splat(0);
                const target_path_size = try parent_dir.readLink(io, path, &target_path_buffer);
                const target_path = target_path_buffer[0..target_path_size];

                // make reader
                var reader = std.Io.Reader.fixed(target_path);

                // create blob header
                var header_buffer: [256]u8 = @splat(0); // should be plenty of space
                const header = try std.mem.print(&header_buffer, "blob {}\x00", .{meta.size});

                var oid: [hash.byteLen(repo_opts.hash)]u8 = @splat(0);
                try hash.hashReader(repo_opts.hash, repo_opts.read_size, &reader, header, &oid);
                if (!std.mem.eql(u8, &entry.oid, &oid)) {
                    return true;
                }
            },
            else => return error.UnexpectedFileKind,
        }
    }
    return false;
}

/// adds the given paths to the index
pub fn addPaths(
    comptime repo_kind: rp.RepoKind,
    comptime repo_opts: rp.RepoOpts(repo_kind),
    state: rp.Repo(repo_kind, repo_opts).State(.read_write),
    io: std.Io,
    allocator: std.mem.Allocator,
    paths: []const []const u8,
) !void {
    // segments are synced once at the end rather than after every file
    if (repo_kind == .xit) state.core.segment_files.sync_deferrals += 1;
    defer if (repo_kind == .xit) {
        state.core.segment_files.sync_deferrals -= 1;
    };

    var index = try idx.Index(repo_kind, repo_opts).init(state.readOnly(), io, allocator);
    defer index.deinit();

    for (paths) |path| {
        const path_parts = try fs.splitPath(allocator, path);
        defer allocator.free(path_parts);

        try index.addOrRemovePath(state, io, path_parts, .add, null);
    }
    if (repo_kind == .xit) try chunk.syncSegment(&state.core.segment_files, io);

    try index.write(allocator, state, io);
}

/// removes the given paths from the index
pub fn unaddPaths(
    comptime repo_kind: rp.RepoKind,
    comptime repo_opts: rp.RepoOpts(repo_kind),
    state: rp.Repo(repo_kind, repo_opts).State(.read_write),
    io: std.Io,
    allocator: std.mem.Allocator,
    paths: []const []const u8,
    opts: UnaddOptions,
) !void {
    var index = try idx.Index(repo_kind, repo_opts).init(state.readOnly(), io, allocator);
    defer index.deinit();

    for (paths) |path| {
        const path_parts = try fs.splitPath(allocator, path);
        defer allocator.free(path_parts);

        if (!opts.recursive and index.children.contains(path)) {
            return error.RecursiveOptionRequired;
        }

        try index.addOrRemovePath(state, io, path_parts, .rm, null);

        // iterate over the HEAD entries and add them to the index
        if (try tr.headTreeEntry(repo_kind, repo_opts, state.readOnly(), io, allocator, path_parts)) |*tree_entry| {
            try index.addTreeEntry(state.readOnly(), io, allocator, tree_entry, path_parts);
        }
    }

    try index.write(allocator, state, io);
}

/// removes the given paths from the index and optionally from the work dir
pub fn removePaths(
    comptime repo_kind: rp.RepoKind,
    comptime repo_opts: rp.RepoOpts(repo_kind),
    state: rp.Repo(repo_kind, repo_opts).State(.read_write),
    io: std.Io,
    allocator: std.mem.Allocator,
    paths: []const []const u8,
    opts: RemoveOptions,
) !void {
    var removed_paths: std.array_hash_map.String(void) = .empty;
    defer removed_paths.deinit(allocator);

    var index = try idx.Index(repo_kind, repo_opts).init(state.readOnly(), io, allocator);
    defer index.deinit();

    for (paths) |path| {
        if (!opts.recursive and index.children.contains(path)) {
            return error.RecursiveOptionRequired;
        }

        // remove from index
        const path_parts = try fs.splitPath(allocator, path);
        defer allocator.free(path_parts);
        try index.addOrRemovePath(state, io, path_parts, .rm, &removed_paths);
    }

    // safety check on the files we're about to remove
    if (!opts.force) {
        var clean_index = try idx.Index(repo_kind, repo_opts).init(state.readOnly(), io, allocator);
        defer clean_index.deinit();

        var head_tree = try tr.Tree(repo_kind, repo_opts).init(state.readOnly(), io, allocator, null);
        defer head_tree.deinit();

        for (removed_paths.keys()) |path| {
            const meta = fs.Metadata.init(io, state.core.work_dir, path) catch |err| switch (err) {
                error.FileNotFound => continue,
                else => |e| return e,
            };

            switch (meta.kind) {
                .file, .sym_link => {
                    var differs_from_head = false;
                    var differs_from_work_dir = false;

                    if (clean_index.entries.get(path)) |*index_entries_for_path| {
                        if (index_entries_for_path[0]) |index_entry| {
                            if (head_tree.entries.get(path)) |head_entry| {
                                if (!index_entry.mode.eql(head_entry.mode) or !std.mem.eql(u8, &index_entry.oid, &head_entry.oid)) {
                                    differs_from_head = true;
                                }
                            }

                            if (try indexDiffersFromWorkDir(repo_kind, repo_opts, io, &index_entry, state.core.work_dir, path, meta)) {
                                differs_from_work_dir = true;
                            }
                        }
                    }

                    if (differs_from_head and differs_from_work_dir) {
                        return error.CannotRemoveFileWithStagedAndUnstagedChanges;
                    } else if (differs_from_head and opts.update_work_dir) {
                        return error.CannotRemoveFileWithStagedChanges;
                    } else if (differs_from_work_dir and opts.update_work_dir) {
                        return error.CannotRemoveFileWithUnstagedChanges;
                    }
                },
                else => {},
            }
        }
    }

    // remove files from the work dir
    if (opts.update_work_dir) {
        for (removed_paths.keys()) |path| {
            try state.core.work_dir.deleteFile(io, path);
            try fs.deleteEmptyParents(io, state.core.work_dir, path);
        }
    }

    try index.write(allocator, state, io);
}

pub fn objectToFile(
    comptime repo_kind: rp.RepoKind,
    comptime repo_opts: rp.RepoOpts(repo_kind),
    state: rp.Repo(repo_kind, repo_opts).State(.read_only),
    io: std.Io,
    allocator: std.mem.Allocator,
    path: []const u8,
    tree_entry: tr.TreeEntry(repo_opts.hash),
) !void {
    if (!validWorktreePath(path)) return error.InvalidObject;

    const oid_hex = std.fmt.bytesToHex(tree_entry.oid, .lower);

    switch (tree_entry.mode.content.object_type) {
        .regular_file => {
            // open the reader
            var obj_rdr = try obj.ObjectReader(repo_kind, repo_opts).init(state, io, allocator, &oid_hex);
            defer obj_rdr.deinit();

            // create parent dir(s)
            if (std.Io.Dir.path.dirname(path)) |dir| {
                try state.core.work_dir.createDirPath(io, dir);
            }

            // open the out file
            const out_flags: std.Io.Dir.CreateFileOptions = switch (builtin.target.os.tag) {
                .windows => .{ .truncate = true },
                else => .{
                    .truncate = true,
                    .permissions = if (tree_entry.mode.content.unix_permission == 0o755) .executable_file else .default_file,
                },
            };
            const out_file = try state.core.work_dir.createFile(io, path, out_flags);
            defer out_file.close(io);

            // write the decompressed data to the output file
            const write_buffer = try allocator.alloc(u8, repo_opts.file_buffer_size);
            defer allocator.free(write_buffer);
            var writer = out_file.writer(io, write_buffer);
            _ = try obj_rdr.interface.streamRemaining(&writer.interface);
            try writer.interface.flush();
        },
        .tree => {
            // load the tree
            var tree_object = try obj.Object(repo_kind, repo_opts).init(state, io, allocator, &oid_hex);
            defer tree_object.deinit();

            // update each entry recursively
            for (tree_object.content.tree.entries.keys(), tree_object.content.tree.entries.values()) |sub_path, entry| {
                const new_path = try fs.joinPath(allocator, &.{ path, sub_path });
                defer allocator.free(new_path);
                try objectToFile(repo_kind, repo_opts, state, io, allocator, new_path, entry);
            }
        },
        .symbolic_link => switch (builtin.target.os.tag) {
            .windows => {
                var new_mode = tree_entry.mode;
                new_mode.content.object_type = .regular_file;
                try objectToFile(repo_kind, repo_opts, state, io, allocator, path, .{ .oid = tree_entry.oid, .mode = new_mode });
            },
            else => {
                // delete file if there is any in this location
                state.core.work_dir.deleteFile(io, path) catch |err| switch (err) {
                    error.FileNotFound => {},
                    else => |e| return e,
                };

                // open the reader
                var obj_rdr = try obj.ObjectReader(repo_kind, repo_opts).init(state, io, allocator, &oid_hex);
                defer obj_rdr.deinit();

                // get path from blob content
                var target_path_buffer: [std.Io.Dir.max_path_bytes]u8 = @splat(0);
                var target_path_writer = std.Io.Writer.fixed(&target_path_buffer);
                const size = try obj_rdr.interface.streamRemaining(&target_path_writer);
                const target_path = target_path_buffer[0..size];

                // create parent dir(s)
                if (std.Io.Dir.path.dirname(path)) |dir| {
                    try state.core.work_dir.createDirPath(io, dir);
                }

                // create the symlink
                try state.core.work_dir.symLink(io, target_path, path, .{});
            },
        },
        // TODO: handle submodules
        .gitlink => return error.SubmodulesNotSupported,
    }
}

fn validWorktreePath(path: []const u8) bool {
    if (path.len == 0 or std.Io.Dir.path.isAbsolute(path)) return false;

    var parts = std.mem.splitAny(u8, path, if (.windows == builtin.target.os.tag) "/\\" else "/");
    while (parts.next()) |part| {
        if (part.len == 0 or
            std.mem.eql(u8, part, ".") or
            std.mem.eql(u8, part, ".."))
        {
            return false;
        }
    }
    return true;
}

pub const TreeToWorkDirChange = enum {
    none,
    untracked,
    modified,
};

fn compareIndexToWorkDir(
    comptime repo_kind: rp.RepoKind,
    comptime repo_opts: rp.RepoOpts(repo_kind),
    io: std.Io,
    entry_maybe: ?idx.Index(repo_kind, repo_opts).Entry,
    parent_dir: std.Io.Dir,
    path: []const u8,
) !TreeToWorkDirChange {
    if (entry_maybe) |entry| {
        if (try indexDiffersFromWorkDir(repo_kind, repo_opts, io, &entry, parent_dir, path, try fs.Metadata.init(io, parent_dir, path))) {
            return .modified;
        } else {
            return .none;
        }
    } else {
        return .untracked;
    }
}

pub const TreeToIndexChange = enum {
    none,
    added,
    deleted,
    modified,
};

fn compareTreeToIndex(
    comptime repo_kind: rp.RepoKind,
    comptime repo_opts: rp.RepoOpts(repo_kind),
    item_maybe: ?tr.TreeEntry(repo_opts.hash),
    entry_maybe: ?idx.Index(repo_kind, repo_opts).Entry,
) TreeToIndexChange {
    if (item_maybe) |item| {
        if (entry_maybe) |entry| {
            if (!entry.mode.eqlExact(item.mode) or !std.mem.eql(u8, &entry.oid, &item.oid)) {
                return .modified;
            } else {
                return .none;
            }
        } else {
            return .deleted;
        }
    } else {
        if (entry_maybe) |_| {
            return .added;
        } else {
            return .none;
        }
    }
}

/// returns any parent of the given path that is a file and isn't
/// tracked by the index, so it cannot be safely removed by checkout.
fn untrackedParent(
    comptime repo_kind: rp.RepoKind,
    comptime repo_opts: rp.RepoOpts(repo_kind),
    io: std.Io,
    work_dir: std.Io.Dir,
    path: []const u8,
    index: *const idx.Index(repo_kind, repo_opts),
) ?[]const u8 {
    var parent = path;
    while (std.Io.Dir.path.dirname(parent)) |next_parent| {
        parent = next_parent;
        const meta = fs.Metadata.init(io, work_dir, next_parent) catch continue;
        if (meta.kind != .file) continue;
        if (!index.entries.contains(next_parent)) {
            return next_parent;
        }
    }
    return null;
}

/// returns true if the given file or one of its descendents (if a dir)
/// isn't tracked by the index, so it cannot be safely removed by checkout
fn untrackedFile(
    comptime repo_kind: rp.RepoKind,
    comptime repo_opts: rp.RepoOpts(repo_kind),
    io: std.Io,
    allocator: std.mem.Allocator,
    work_dir: std.Io.Dir,
    path: []const u8,
    index: *const idx.Index(repo_kind, repo_opts),
) !bool {
    const meta = try fs.Metadata.init(io, work_dir, path);
    switch (meta.kind) {
        .file, .sym_link => return !index.entries.contains(path),
        .directory => {
            var dir = try work_dir.openDir(io, path, .{ .iterate = true });
            defer dir.close(io);
            var iter = dir.iterate();
            while (try iter.next(io)) |dir_entry| {
                const subpath = try fs.joinPath(allocator, &.{ path, dir_entry.name });
                defer allocator.free(subpath);
                if (try untrackedFile(repo_kind, repo_opts, io, allocator, work_dir, subpath, index)) {
                    return true;
                }
            }
            return false;
        },
        else => return false,
    }
}

pub fn migrate(
    comptime repo_kind: rp.RepoKind,
    comptime repo_opts: rp.RepoOpts(repo_kind),
    state: rp.Repo(repo_kind, repo_opts).State(.read_write),
    io: std.Io,
    allocator: std.mem.Allocator,
    tree_diff: tr.TreeDiff(repo_kind, repo_opts),
    index: *idx.Index(repo_kind, repo_opts),
    update_work_dir: bool,
    dry_run: bool,
    switch_result_maybe: ?*Switch(repo_kind, repo_opts),
) !void {
    var add_files: std.array_hash_map.String(tr.TreeEntry(repo_opts.hash)) = .empty;
    defer add_files.deinit(allocator);
    var remove_files: std.array_hash_map.String(void) = .empty;
    defer remove_files.deinit(allocator);

    for (tree_diff.changes.keys(), tree_diff.changes.values()) |path, change| {
        if (change.new) |new| {
            // the file is being added or edited
            try add_files.put(allocator, path, new);
        } else {
            // the file is being removed
            try remove_files.put(allocator, path, {});
        }
        // check for conflicts
        if (switch_result_maybe) |switch_result| {
            const entry_maybe = if (index.entries.get(path)) |*entries_for_path| (entries_for_path[0] orelse return error.NullEntry) else null;
            if (compareTreeToIndex(repo_kind, repo_opts, change.old, entry_maybe) != .none and compareTreeToIndex(repo_kind, repo_opts, change.new, entry_maybe) != .none) {
                switch_result.setConflict();
                try switch_result.result.conflict.stale_files.put(switch_result.arena.allocator(), path, {});
            } else {
                const meta = fs.Metadata.init(io, state.core.work_dir, path) catch |err| switch (err) {
                    error.FileNotFound, error.NotDir => {
                        // if the path doesn't exist in the work dir,
                        // but one of its parents *does* exist and isn't tracked
                        if (untrackedParent(repo_kind, repo_opts, io, state.core.work_dir, path, index)) |_| {
                            switch_result.setConflict();
                            if (entry_maybe) |_| {
                                try switch_result.result.conflict.stale_files.put(switch_result.arena.allocator(), path, {});
                            } else if (change.new) |_| {
                                try switch_result.result.conflict.untracked_overwritten.put(switch_result.arena.allocator(), path, {});
                            } else {
                                try switch_result.result.conflict.untracked_removed.put(switch_result.arena.allocator(), path, {});
                            }
                        }
                        continue;
                    },
                    else => |e| return e,
                };
                switch (meta.kind) {
                    .file, .sym_link => {
                        // if the path is a file that differs from the index
                        if (try compareIndexToWorkDir(repo_kind, repo_opts, io, entry_maybe, state.core.work_dir, path) != .none) {
                            switch_result.setConflict();
                            if (entry_maybe) |_| {
                                try switch_result.result.conflict.stale_files.put(switch_result.arena.allocator(), path, {});
                            } else if (change.new) |_| {
                                try switch_result.result.conflict.untracked_overwritten.put(switch_result.arena.allocator(), path, {});
                            } else {
                                try switch_result.result.conflict.untracked_removed.put(switch_result.arena.allocator(), path, {});
                            }
                        }
                    },
                    .directory => {
                        // if the path is a dir with a descendent that isn't in the index
                        if (try untrackedFile(repo_kind, repo_opts, io, allocator, state.core.work_dir, path, index)) {
                            switch_result.setConflict();
                            if (entry_maybe) |_| {
                                try switch_result.result.conflict.stale_files.put(switch_result.arena.allocator(), path, {});
                            } else {
                                try switch_result.result.conflict.stale_dirs.put(switch_result.arena.allocator(), path, {});
                            }
                        }
                    },
                    else => {},
                }
            }
        }
    }

    // if there are any unresolved conflicts, either exit with an error
    // or (if -f is being used) replace the conflicting index entries
    for (index.entries.keys(), index.entries.values()) |path, *index_entries_for_path| {
        // ignore non-conflict entries
        if (index_entries_for_path[0]) |_| {
            continue;
        }
        // we can't switch if there is an unresolved merge conflict
        else if (switch_result_maybe) |switch_result| {
            switch_result.setConflict();
            try switch_result.result.conflict.stale_files.put(switch_result.arena.allocator(), path, {});
        }
        // if we are using -f, and the conflicting file isn't being removed,
        // just add it so the index is updated (making it non-conflicting)
        // and the work dir is (optionally) updated
        else if (!remove_files.contains(path) and !add_files.contains(path)) {
            const conflict_entry = index_entries_for_path[2] orelse index_entries_for_path[3] orelse return error.NullEntry;
            try add_files.put(allocator, path, .{ .oid = conflict_entry.oid, .mode = conflict_entry.mode });
        }
    }

    if (switch_result_maybe) |switch_result| {
        if (.conflict == switch_result.result) {
            return;
        }
    }

    if (dry_run) return;

    for (remove_files.keys()) |path| {
        // update work dir
        if (update_work_dir) {
            state.core.work_dir.deleteFile(io, path) catch |err| switch (err) {
                error.FileNotFound => {},
                else => |e| return e,
            };
            try fs.deleteEmptyParents(io, state.core.work_dir, path);
        }
        // update index
        try index.removePath(path, null);
        try index.removeChildren(path, null);
    }

    // temporary old chunk layout support: adding back a file that was just
    // checked out only appends chunks when its object is in the old layout.
    // segments are then synced once at the end rather than after every file.
    if (repo_kind == .xit) state.core.segment_files.sync_deferrals += 1;
    defer if (repo_kind == .xit) {
        state.core.segment_files.sync_deferrals -= 1;
    };

    for (add_files.keys(), add_files.values()) |path, tree_entry| {
        if (update_work_dir) {
            // update the work dir and index from the new file
            try objectToFile(repo_kind, repo_opts, state.readOnly(), io, allocator, path, tree_entry);
            try index.addPath(state, io, path, &tree_entry);
        } else {
            // update the index directly from the tree
            const path_parts = try fs.splitPath(allocator, path);
            defer allocator.free(path_parts);
            try index.addTreeEntry(state.readOnly(), io, allocator, &tree_entry, path_parts);
        }
    }
    // temporary old chunk layout support
    if (repo_kind == .xit) try chunk.syncSegment(&state.core.segment_files, io);
}

pub fn restore(
    comptime repo_kind: rp.RepoKind,
    comptime repo_opts: rp.RepoOpts(repo_kind),
    state: rp.Repo(repo_kind, repo_opts).State(.read_only),
    io: std.Io,
    allocator: std.mem.Allocator,
    path_parts: []const []const u8,
) !void {
    if (path_parts.len == 0) {
        // get the current commit
        const current_oid = try rf.readHeadRecur(repo_kind, repo_opts, state, io);
        var commit_object = try obj.Object(repo_kind, repo_opts).init(state, io, allocator, &current_oid);
        defer commit_object.deinit();

        // get the tree of the current commit
        var tree_object = try obj.Object(repo_kind, repo_opts).init(state, io, allocator, &commit_object.content.commit.tree);
        defer tree_object.deinit();

        const entries = &tree_object.content.tree.entries;
        for (entries.keys(), entries.values()) |name, tree_entry| {
            try objectToFile(repo_kind, repo_opts, state, io, allocator, name, tree_entry);
        }
    } else {
        const tree_entry = try tr.headTreeEntry(repo_kind, repo_opts, state, io, allocator, path_parts) orelse return error.ObjectNotFound;
        const path = try fs.joinPath(allocator, path_parts);
        defer allocator.free(path);
        try objectToFile(repo_kind, repo_opts, state, io, allocator, path, tree_entry);
    }
}

pub fn ResetInput(comptime hash_kind: hash.HashKind) type {
    return struct {
        target: ?rf.RefOrOid(hash_kind),
        force: bool = false,
    };
}

pub fn SwitchInput(comptime hash_kind: hash.HashKind) type {
    return struct {
        kind: enum {
            @"switch",
            reset,
        } = .@"switch",
        target: ?rf.RefOrOid(hash_kind),
        update_work_dir: bool = true,
        force: bool = false,
        dry_run: bool = false,
    };
}

pub fn Switch(comptime repo_kind: rp.RepoKind, comptime repo_opts: rp.RepoOpts(repo_kind)) type {
    return struct {
        arena: *std.heap.ArenaAllocator,
        allocator: std.mem.Allocator,
        result: union(enum) {
            success,
            conflict: struct {
                stale_files: std.array_hash_map.String(void),
                stale_dirs: std.array_hash_map.String(void),
                untracked_overwritten: std.array_hash_map.String(void),
                untracked_removed: std.array_hash_map.String(void),
            },
        },

        pub fn init(
            state: rp.Repo(repo_kind, repo_opts).State(.read_write),
            io: std.Io,
            allocator: std.mem.Allocator,
            input: SwitchInput(repo_opts.hash),
        ) !Switch(repo_kind, repo_opts) {
            // get the current oid
            var head_buffer: [rf.MAX_REF_CONTENT_SIZE]u8 = @splat(0);
            const head_maybe = try rf.readHead(repo_kind, repo_opts, state.readOnly(), io, &head_buffer);
            const current_oid_maybe = if (head_maybe) |head| try rf.readRecur(repo_kind, repo_opts, state.readOnly(), io, head) else null;

            // get the target oid
            const target, const target_oid =
                if (input.target) |target|
                    .{ target, try rf.readRecur(repo_kind, repo_opts, state.readOnly(), io, target) orelse return error.InvalidSwitchTarget }
                else
                    // if target is null, just set it to the current oid (useful when we just want to reset back to HEAD)
                    .{ head_maybe orelse return error.HeadNotFound, current_oid_maybe orelse return error.HeadNotFound };

            const arena = try allocator.create(std.heap.ArenaAllocator);
            arena.* = std.heap.ArenaAllocator.init(allocator);
            errdefer {
                arena.deinit();
                allocator.destroy(arena);
            }

            var switch_result = Switch(repo_kind, repo_opts){
                .arena = arena,
                .allocator = allocator,
                .result = .{ .success = {} },
            };

            // compare the commits
            var tree_diff = tr.TreeDiff(repo_kind, repo_opts).init(arena.allocator());
            try tree_diff.compare(state.readOnly(), io, if (current_oid_maybe) |current_oid| &current_oid else null, &target_oid, null);

            // when this block ends, the git backend's lock on the index file is
            // released, renaming the lock file into place
            {
                // the git backend needs a lock on the index file while it's updated
                var lock_maybe: ?fs.LockFile = null;
                defer if (lock_maybe) |*lock| lock.deinit(io);
                const write_state: rp.Repo(repo_kind, repo_opts).State(.read_write) = switch (repo_kind) {
                    .git => blk: {
                        const lock = try fs.LockFile.init(io, state.core.repo_dir, "index");
                        lock_maybe = lock;
                        break :blk .{ .core = state.core, .extra = .{ .lock_file_maybe = lock.lock_file } };
                    },
                    .xit => state,
                };

                // read index
                var index = try idx.Index(repo_kind, repo_opts).init(state.readOnly(), io, allocator);
                defer index.deinit();

                if (input.force) {
                    // aborting a merge must also undo its clean, staged changes
                    var target_tree = try tr.Tree(repo_kind, repo_opts).init(state.readOnly(), io, allocator, &target_oid);
                    defer target_tree.deinit();
                    for (target_tree.entries.keys(), target_tree.entries.values()) |path, entry| {
                        // a conflict entry at a target directory only needs to leave the index
                        var parent_maybe = std.Io.Dir.path.dirname(path);
                        while (parent_maybe) |parent| : (parent_maybe = std.Io.Dir.path.dirname(parent)) {
                            if (index.entries.get(parent)) |entries| {
                                if (entries[0] == null) try index.removePath(parent, null);
                            }
                        }
                        const staged = if (index.entries.get(path)) |entries| entries[0] else null;
                        if (compareTreeToIndex(repo_kind, repo_opts, entry, staged) == .none) continue;
                        const owned_path = try tree_diff.arena.allocator().dupe(u8, path);
                        try tree_diff.changes.put(tree_diff.allocator, owned_path, .{ .old = null, .new = entry });
                    }
                    for (index.entries.keys()) |path| {
                        if (!target_tree.entries.contains(path)) {
                            const owned_path = try tree_diff.arena.allocator().dupe(u8, path);
                            try tree_diff.changes.put(tree_diff.allocator, owned_path, .{ .old = null, .new = null });
                        }
                    }
                }

                // update the work dir
                try migrate(repo_kind, repo_opts, state, io, allocator, tree_diff, &index, input.update_work_dir, input.dry_run, if (input.force) null else &switch_result);

                // return early if conflict
                if (.conflict == switch_result.result) {
                    return switch_result;
                }

                if (input.dry_run) return switch_result;

                // update the index
                try index.write(allocator, write_state, io);

                // update HEAD
                switch (input.kind) {
                    .@"switch" => try rf.replaceHead(repo_kind, repo_opts, state, io, target),
                    .reset => try rf.updateHead(repo_kind, repo_opts, state, io, &target_oid),
                }

                // finish lock
                if (lock_maybe) |*lock| lock.success = true;
            }

            // if -f, we need to clean up stored merge state as well
            if (input.force) {
                try mrg.removeMergeState(repo_kind, repo_opts, state, io);
            }

            return switch_result;
        }

        pub fn deinit(self: *Switch(repo_kind, repo_opts)) void {
            self.arena.deinit();
            self.allocator.destroy(self.arena);
        }

        pub fn setConflict(self: *Switch(repo_kind, repo_opts)) void {
            if (.conflict != self.result) {
                self.result = .{
                    .conflict = .{
                        .stale_files = .empty,
                        .stale_dirs = .empty,
                        .untracked_overwritten = .empty,
                        .untracked_removed = .empty,
                    },
                };
            }
        }
    };
}
