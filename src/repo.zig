const std = @import("std");
const hash = @import("./hash.zig");
const obj = @import("./object.zig");
const bch = @import("./branch.zig");
const work = @import("./workdir.zig");
const rf = @import("./ref.zig");
const fs = @import("./fs.zig");
const df = @import("./diff.zig");
const patch = @import("./patch.zig");
const mrg = @import("./merge.zig");
const cfg = @import("./config.zig");
const tg = @import("./tag.zig");
const tr = @import("./tree.zig");
const net = @import("./net.zig");
const net_refspec = @import("./net/refspec.zig");
const un = @import("./undo.zig");
const gc = @import("./gc.zig");
const chunk = @import("./chunk.zig");
const server_upload_pack = @import("./net/server/upload_pack.zig");
const server_receive_pack = @import("./net/server/receive_pack.zig");
const server_http_backend = @import("./net/server/http_backend.zig");

pub const ProgressKind = enum {
    writing_object_from_pack,
    writing_object,
    writing_patch,
    enumerating_object,
    compressing_object,
    checking_object,
    walking_commit,
    walking_patch,
    preparing_patch_walk,
    sending_bytes,
    receiving_bytes,
    pruning_database,
    compacting_database,
    rewriting_segments,
};

pub const ProgressEvent = union(enum) {
    start: struct {
        kind: ProgressKind,
        estimated_total_items: usize,
    },
    complete_one: ProgressKind,
    complete_total: struct {
        kind: ProgressKind,
        count: usize,
    },
    child_text: []const u8,
    end: ProgressKind,
    text: []const u8,
};

pub const RepoKind = enum {
    git,
    xit,
};

/// repo opts with a known hash kind
pub fn RepoOpts(comptime repo_kind: RepoKind) type {
    return RepoOptsInternal(repo_kind, true);
}

/// repo opts with an unknown hash kind (used when first opening a repo, before we know the hash kind)
pub fn AnyRepoOpts(comptime repo_kind: RepoKind) type {
    return RepoOptsInternal(repo_kind, false);
}

fn RepoOptsInternal(comptime repo_kind: RepoKind, comptime hash_kind_known: bool) type {
    return struct {
        hash: HashKindType = if (hash_kind_known) .sha1 else null,
        buffer_size: usize = 2048,
        file_buffer_size: usize = 65536,
        net_buffer_size: usize = 65536,
        read_size: usize = 2048,
        max_read_size: usize = 4096,
        // these three decide which new blobs are text. lines already stored in
        // patch data stay readable, so lowering them doesn't reclassify existing
        // snapshots; a file only becomes binary at its next change.
        max_line_size: usize = 10_000, // a line this long or longer marks a file binary, such as minified javascript
        max_line_count: usize = 1_000_000, // lines cost memory beyond their bytes, especially in the patch system
        max_text_size: u64 = 50 * 1024 * 1024, // text files are read whole, so this bounds memory per file
        max_tree_size: u64 = 1_000_000, // max size in bytes of a single tree object before reading it is aborted with error.TreeTooLarge
        max_diff_work: u64 = 100_000_000, // myers search steps per file before the rest of its diff is marked changed instead of searched
        max_total_line_count: usize = 50_000_000, // max total lines across all files in a displayed diff before it is aborted with error.DiffTooLarge
        max_hunk_edits: ?usize = 500, // breaks large hunks into smaller ones; must be set to null to make diffs compatible with git apply and patch
        delta_window_size: usize = 10, // how many previous objects to try delta-compressing against when writing a pack
        delta_max_depth: usize = 50, // max delta chain length in packs written by us
        delta_big_file_threshold: u64 = 8 * 1024 * 1024, // objects larger than this are never delta-compressed
        is_test: bool = false,
        ProgressCtx: type = void,
        extra: Extra = .{},

        const HashKindType = if (hash_kind_known) hash.HashKind else ?hash.HashKind;

        const Extra = switch (repo_kind) {
            .git => struct {},
            .xit => struct {
                init_db: bool = true, // if false, db will be void (used by AnyRepo)
                compress_chunks: bool = true,
            },
        };

        pub fn toRepoOptsWithHash(self: RepoOptsInternal(repo_kind, false), hash_kind: hash.HashKind) RepoOpts(repo_kind) {
            var repo_opts: RepoOpts(repo_kind) = .{};
            @setEvalBranchQuota(5000);
            inline for (@typeInfo(RepoOptsInternal(repo_kind, hash_kind_known)).@"struct".field_names) |field_name| {
                if (std.mem.eql(u8, "hash", field_name)) {
                    continue;
                }
                @field(repo_opts, field_name) = @field(self, field_name);
            }
            repo_opts.hash = hash_kind;
            return repo_opts;
        }

        pub fn toRepoOpts(self: RepoOptsInternal(repo_kind, false)) RepoOpts(repo_kind) {
            return self.toRepoOptsWithHash(self.hash orelse (RepoOpts(repo_kind){}).hash);
        }
    };
}

pub const InitOpts = struct {
    bare: bool = false,
    cwd_path: ?[]const u8 = null,
    path: []const u8,
    create_default_branch: ?[]const u8 = "master",
    require_repo_root: bool = false,
    /// path of the config file to read beneath the repo's own config.
    /// this is null by default so nothing outside the repo can affect it
    /// unless the caller asks for it (see `cfg.globalConfigPath`).
    global_config_path: ?[]const u8 = null,
    /// path of the dir to put scratch databases in, such as the one a pack is
    /// written from. they go in the repo dir if this is null, but a repo on a
    /// network volume can keep them on a local disk instead.
    temp_path: ?[]const u8 = null,
};

pub fn Repo(comptime repo_kind: RepoKind, comptime repo_opts: RepoOpts(repo_kind)) type {
    return struct {
        comptime self_repo_kind: RepoKind = repo_kind,
        comptime self_repo_opts: RepoOpts(repo_kind) = repo_opts,

        core: Core,

        pub const Core = switch (repo_kind) {
            .git => struct {
                cwd_path: []const u8,
                cwd: std.Io.Dir,
                work_path: []const u8,
                work_dir: std.Io.Dir,
                repo_dir: std.Io.Dir,
                global_config_path: ?[]const u8,
                temp_path: ?[]const u8,

                pub fn latestMoment(_: *@This()) !void {}
            },
            .xit => struct {
                cwd_path: []const u8,
                cwd: std.Io.Dir,
                work_path: []const u8,
                work_dir: std.Io.Dir,
                repo_dir: std.Io.Dir,
                global_config_path: ?[]const u8,
                temp_path: ?[]const u8,
                db_file: std.Io.File,
                db: DB,
                segment_files: chunk.SegmentFiles = .{},
                /// held shared while the repo is open (see src/chunk.zig).
                /// null when it can't be taken, as where files can't be locked.
                reader_lock_file: ?std.Io.File,

                /// used by read-only fns to get a moment without starting a transaction
                pub fn latestMoment(self: *@This()) !DB.HashMap(.read_only) {
                    return self.momentAt(-1) catch |err| switch (err) {
                        error.TransactionNotFound => error.DatabaseIsEmpty,
                        else => err,
                    };
                }

                /// the moment at `index` in the history. negative indices count
                /// back from the end, so -1 is the latest
                pub fn momentAt(self: *@This(), index: i65) !DB.HashMap(.read_only) {
                    if (self.db.tx_start != null) return error.NotMeantToRunInTransaction;
                    const history = try DB.ArrayList(.read_only).init(self.db.rootCursor().readOnly());
                    const cursor = try history.getCursor(index) orelse return error.TransactionNotFound;
                    return try DB.HashMap(.read_only).init(cursor);
                }
            },
        };

        pub const DB = switch (repo_kind) {
            .git => void,
            .xit => if (repo_opts.extra.init_db) @import("xitdb").Database(.buffered_file, hash.HashInt(repo_opts.hash)) else void,
        };

        pub const WriteMode = switch (repo_kind) {
            .git => enum { read_only, read_write },
            .xit => @import("xitdb").WriteMode,
        };

        // the data representing a moment in time in xitdb.
        // not used at all on the git side.
        pub fn Moment(comptime write_mode: WriteMode) type {
            return switch (repo_kind) {
                .git => void,
                .xit => DB.HashMap(write_mode),
            };
        }

        // bundle of the repo's state that is passed to internal functions
        pub fn State(comptime write_mode: WriteMode) type {
            return struct {
                core: *Core,
                extra: Extra,

                pub const Extra = switch (repo_kind) {
                    .git => switch (write_mode) {
                        .read_only => struct {
                            moment: *void = undefined, // does nothing, but allows `{ .moment = &moment }` to compile
                        },
                        .read_write => struct {
                            lock_file_maybe: ?std.Io.File = null,
                        },
                    },
                    .xit => struct {
                        moment: *DB.HashMap(write_mode),
                    },
                };

                pub fn isBare(self: @This(), io: std.Io, allocator: std.mem.Allocator) !bool {
                    const state = if (write_mode == .read_write) self.readOnly() else self;
                    var config = try cfg.Config(repo_kind, repo_opts).init(state, io, allocator);
                    defer config.deinit();
                    if (config.local_sections.get("core")) |vars| {
                        if (vars.get("bare")) |value| return cfg.parseBool(value);
                    }
                    return false;
                }

                pub fn readOnly(self: State(.read_write)) State(.read_only) {
                    return switch (repo_kind) {
                        .git => .{ .core = self.core, .extra = .{} },
                        .xit => .{ .core = self.core, .extra = .{ .moment = @ptrCast(self.extra.moment) } },
                    };
                }
            };
        }

        pub fn init(io: std.Io, allocator: std.mem.Allocator, opts: InitOpts) !Repo(repo_kind, repo_opts) {
            const cwd_path = opts.cwd_path orelse opts.path;
            if (!std.Io.Dir.path.isAbsolute(cwd_path)) return error.PathMustBeAbsolute;
            if (opts.temp_path) |path| if (!std.Io.Dir.path.isAbsolute(path)) return error.PathMustBeAbsolute;

            const global_config_path = if (opts.global_config_path) |path| try allocator.dupe(u8, path) else null;
            errdefer if (global_config_path) |path| allocator.free(path);
            const temp_path = if (opts.temp_path) |path| try allocator.dupe(u8, path) else null;
            errdefer if (temp_path) |path| allocator.free(path);

            // resolve cwd path to ensure it is well-formed
            const cwd_path_resolved = try std.Io.Dir.path.resolveAlloc(allocator, &.{ cwd_path, "." });
            errdefer allocator.free(cwd_path_resolved);

            var cwd = try std.Io.Dir.cwd().createDirPathOpen(io, cwd_path_resolved, .{});
            errdefer cwd.close(io);

            // resolve work path to ensure it is well-formed
            if (!std.Io.Dir.path.isAbsolute(opts.path)) return error.PathMustBeAbsolute;
            const work_path_resolved = try std.Io.Dir.path.resolveAlloc(allocator, &.{ opts.path, "." });
            errdefer allocator.free(work_path_resolved);

            var work_dir = try cwd.createDirPathOpen(io, work_path_resolved, .{ .open_options = .{ .iterate = opts.bare } });
            errdefer work_dir.close(io);

            if (repo_kind == .git and !opts.bare and try isGitDirectory(io, work_dir)) return error.RepoAlreadyExists;

            if (opts.bare) {
                var entries = work_dir.iterate();
                if (try entries.next(io) != null) return error.UnexpectedFilesInTargetDirectory;
            }

            const repo_dir_name: []const u8 = if (repo_kind == .git and opts.bare) "." else switch (repo_kind) {
                .git => ".git",
                .xit => ".xit",
            };

            // return if dir already exists
            if (!(repo_kind == .git and opts.bare)) {
                var repo_dir_or_err = work_dir.openDir(io, repo_dir_name, .{});
                if (repo_dir_or_err) |*repo_dir| {
                    repo_dir.close(io);
                    return error.RepoAlreadyExists;
                } else |_| {}
            }

            var repo_dir = try work_dir.createDirPathOpen(io, repo_dir_name, .{});
            errdefer repo_dir.close(io);

            switch (repo_kind) {
                .git => {
                    // make a few dirs inside of .git
                    try repo_dir.createDirPath(io, "objects");
                    try repo_dir.createDirPath(io, "objects/pack");
                    try repo_dir.createDirPath(io, "refs");
                    try repo_dir.createDirPath(io, "refs/heads");

                    var self = Repo(repo_kind, repo_opts){
                        .core = .{
                            .cwd_path = cwd_path_resolved,
                            .cwd = cwd,
                            .work_path = work_path_resolved,
                            .work_dir = work_dir,
                            .repo_dir = repo_dir,
                            .global_config_path = global_config_path,
                            .temp_path = temp_path,
                        },
                    };

                    try self.initState(io, allocator, opts);

                    return self;
                },
                .xit => {
                    const reader_lock_file = try repo_dir.createFile(io, "reader-lock", .{ .lock = .shared });
                    errdefer reader_lock_file.close(io);

                    // create the db file
                    const db_file = try repo_dir.createFile(io, "db", .{ .exclusive = true, .lock = .none, .read = true });
                    errdefer db_file.close(io);

                    const buffer_ptr = try allocator.create(std.Io.Writer.Allocating);
                    errdefer allocator.destroy(buffer_ptr);

                    buffer_ptr.* = std.Io.Writer.Allocating.init(allocator);
                    errdefer buffer_ptr.deinit();

                    // make the db
                    var self = Repo(repo_kind, repo_opts){
                        .core = .{
                            .cwd_path = cwd_path_resolved,
                            .cwd = cwd,
                            .work_path = work_path_resolved,
                            .work_dir = work_dir,
                            .repo_dir = repo_dir,
                            .global_config_path = global_config_path,
                            .temp_path = temp_path,
                            .db_file = db_file,
                            .reader_lock_file = reader_lock_file,
                            .db = try DB.init(io, .{
                                .file = db_file,
                                .buffer = buffer_ptr,
                                .hash_id = .{ .id = hash.hashId(repo_opts.hash) },
                            }),
                        },
                    };

                    try self.initState(io, allocator, opts);

                    return self;
                },
            }
        }

        pub fn open(io: std.Io, allocator: std.mem.Allocator, opts: InitOpts) !Repo(repo_kind, repo_opts) {
            const cwd_path = opts.cwd_path orelse opts.path;
            if (!std.Io.Dir.path.isAbsolute(cwd_path)) return error.PathMustBeAbsolute;
            if (opts.temp_path) |path| if (!std.Io.Dir.path.isAbsolute(path)) return error.PathMustBeAbsolute;

            const global_config_path = if (opts.global_config_path) |path| try allocator.dupe(u8, path) else null;
            errdefer if (global_config_path) |path| allocator.free(path);
            const temp_path = if (opts.temp_path) |path| try allocator.dupe(u8, path) else null;
            errdefer if (temp_path) |path| allocator.free(path);

            // resolve cwd path to ensure it is well-formed
            const cwd_path_resolved = try std.Io.Dir.path.resolveAlloc(allocator, &.{ cwd_path, "." });
            errdefer allocator.free(cwd_path_resolved);

            var cwd = try std.Io.Dir.openDirAbsolute(io, cwd_path_resolved, .{});
            errdefer cwd.close(io);

            const repo_dir_name = switch (repo_kind) {
                .git => ".git",
                .xit => ".xit",
            };

            // search nested storage first, then conventional bare git storage.
            var dir_path_maybe: ?[]const u8 = opts.path;
            var metadata_at_root = false;
            while (dir_path_maybe) |dir_path| {
                var candidate = try std.Io.Dir.openDirAbsolute(io, dir_path, .{});
                defer candidate.close(io);
                if (candidate.openDir(io, repo_dir_name, .{})) |nested| {
                    nested.close(io);
                    break;
                } else |err| switch (err) {
                    error.FileNotFound => {},
                    error.NotDir => return error.UnsupportedRepoLayout,
                    else => return err,
                }
                // an explicit .xit or .git path still belongs to its outer repo.
                if (std.mem.eql(u8, std.Io.Dir.path.basename(dir_path), repo_dir_name)) {
                    dir_path_maybe = std.Io.Dir.path.dirname(dir_path);
                    continue;
                }
                if (repo_kind == .git and try isGitDirectory(io, candidate)) {
                    metadata_at_root = true;
                    break;
                }
                if (opts.require_repo_root) return error.RepoNotFound;
                dir_path_maybe = std.Io.Dir.path.dirname(dir_path);
            }

            const work_path = dir_path_maybe orelse return error.RepoNotFound;
            if (!std.Io.Dir.path.isAbsolute(work_path)) return error.PathMustBeAbsolute;
            const work_path_resolved = try std.Io.Dir.path.resolveAlloc(allocator, &.{ work_path, "." });
            errdefer allocator.free(work_path_resolved);
            var work_dir = try std.Io.Dir.openDirAbsolute(io, work_path_resolved, .{});
            errdefer work_dir.close(io);
            var repo_dir = try work_dir.openDir(io, if (metadata_at_root) "." else repo_dir_name, .{});
            errdefer repo_dir.close(io);
            if (repo_kind == .git) {
                if (repo_dir.access(io, "commondir", .{})) |_| return error.UnsupportedRepoLayout else |err| {
                    if (err != error.FileNotFound) return err;
                }
            }

            switch (repo_kind) {
                .git => {
                    var self = Repo(repo_kind, repo_opts){
                        .core = .{
                            .cwd_path = cwd_path_resolved,
                            .cwd = cwd,
                            .work_path = work_path_resolved,
                            .work_dir = work_dir,
                            .repo_dir = repo_dir,
                            .global_config_path = global_config_path,
                            .temp_path = temp_path,
                        },
                    };
                    var config = try self.listConfig(io, allocator);
                    defer config.deinit();
                    const extensions: cfg.Variables = config.local_sections.get("extensions") orelse .empty;
                    const core: cfg.Variables = config.local_sections.get("core") orelse .empty;
                    const format = extensions.get("objectformat") orelse "sha1";
                    const hash_kind = std.meta.stringToEnum(hash.HashKind, format) orelse return error.UnsupportedObjectFormat;
                    if (hash_kind != repo_opts.hash) return error.UnexpectedHashKind;
                    if (repo_opts.hash == .sha256) {
                        // other repository extensions may require storage we don't maintain
                        for (extensions.keys()) |name| {
                            if (!std.mem.eql(u8, name, "objectformat")) return error.UnsupportedOperationForSha256;
                        }
                        const version = core.get("repositoryformatversion") orelse return error.UnsupportedOperationForSha256;
                        if (!std.mem.eql(u8, version, "1")) return error.UnsupportedOperationForSha256;
                    }
                    if (core.contains("worktree")) return error.UnsupportedRepoLayout;
                    const is_bare = if (core.get("bare")) |value| cfg.parseBool(value) else false;
                    if (metadata_at_root and !is_bare) return error.UnsupportedRepoLayout;
                    return self;
                },
                .xit => {
                    // repos from older formats kept chunks in a separate entry.
                    if (repo_dir.access(io, "chunks", .{})) |_| {
                        return error.RepoFormatTooOld;
                    } else |err| switch (err) {
                        error.FileNotFound => {},
                        else => |e| return e,
                    }

                    // taken before the db is opened, so a gc deleting
                    // segments finishes first (see src/chunk.zig). where it
                    // can't be created it is opened if it exists, and the
                    // repo goes without it otherwise.
                    const reader_lock_file = repo_dir.createFile(io, "reader-lock", .{ .truncate = false, .lock = .shared }) catch |err| switch (err) {
                        error.AccessDenied, error.PermissionDenied, error.FileLocksUnsupported => repo_dir.openFile(io, "reader-lock", .{ .lock = .shared }) catch null,
                        else => |e| return e,
                    };
                    errdefer if (reader_lock_file) |file| file.close(io);

                    var db_file = repo_dir.openFile(io, "db", .{ .mode = .read_write, .lock = .none }) catch |err| switch (err) {
                        error.FileNotFound => return error.RepoNotFound,
                        else => |e| return e,
                    };
                    errdefer db_file.close(io);

                    return .{
                        .core = .{
                            .cwd_path = cwd_path_resolved,
                            .cwd = cwd,
                            .work_path = work_path_resolved,
                            .work_dir = work_dir,
                            .repo_dir = repo_dir,
                            .global_config_path = global_config_path,
                            .temp_path = temp_path,
                            .db_file = db_file,
                            .reader_lock_file = reader_lock_file,
                            .db = if (repo_opts.extra.init_db) blk: {
                                const buffer_ptr = try allocator.create(std.Io.Writer.Allocating);
                                errdefer allocator.destroy(buffer_ptr);

                                buffer_ptr.* = std.Io.Writer.Allocating.init(allocator);
                                errdefer buffer_ptr.deinit();

                                const hash_id = hash.hashId(repo_opts.hash);
                                const db = try DB.init(io, .{
                                    .file = db_file,
                                    .buffer = buffer_ptr,
                                    .hash_id = .{ .id = hash_id },
                                });
                                if (db.header.hash_id.id != hash_id) return error.UnexpectedHashKind;
                                break :blk db;
                            } else {},
                        },
                    };
                },
            }
        }

        fn initState(self: *@This(), io: std.Io, allocator: std.mem.Allocator, opts: InitOpts) !void {
            if (repo_kind == .git) {
                try self.addConfig(io, allocator, .{ .name = "core.bare", .value = if (opts.bare) "true" else "false" });
                if (repo_opts.hash == .sha256) {
                    try self.addConfig(io, allocator, .{ .name = "core.repositoryformatversion", .value = "1" });
                    try self.addConfig(io, allocator, .{ .name = "extensions.objectformat", .value = "sha256" });
                }
                if (opts.create_default_branch) |default_branch_name| {
                    try self.addBranch(io, .{ .name = default_branch_name });
                    try self.resetAdd(io, .{ .ref = .{ .kind = .head, .name = default_branch_name } });
                }
            } else {
                const Ctx = struct {
                    core: *Core,
                    io: std.Io,
                    allocator: std.mem.Allocator,
                    opts: InitOpts,
                    pub fn run(ctx: @This(), cursor: *DB.Cursor(.read_write)) !void {
                        var moment = try DB.HashMap(.read_write).init(cursor.*);
                        const state = State(.read_write){ .core = ctx.core, .extra = .{ .moment = &moment } };
                        var config = try cfg.Config(repo_kind, repo_opts).init(state.readOnly(), ctx.io, ctx.allocator);
                        defer config.deinit();
                        const bare_config = cfg.AddConfigInput{ .name = "core.bare", .value = if (ctx.opts.bare) "true" else "false" };
                        try config.add(state, ctx.io, bare_config);

                        // like git, the default branch stays unborn until its first commit:
                        // HEAD names it, but no empty ref is stored that would list it
                        if (ctx.opts.create_default_branch) |name| {
                            const target: rf.RefOrOid(repo_opts.hash) = .{ .ref = .{ .kind = .head, .name = name } };
                            try rf.replaceHead(repo_kind, repo_opts, state, ctx.io, target);
                            try un.write(repo_opts, state, std.Io.Timestamp.now(ctx.io, .real).toSeconds(), .{ .reset_add = .{ .target = target } });
                        } else {
                            try un.write(repo_opts, state, std.Io.Timestamp.now(ctx.io, .real).toSeconds(), .{ .config = .{ .action = .{ .add = bare_config } } });
                        }
                    }
                };
                try self.core.db_file.lock(io, .exclusive);
                defer self.core.db_file.unlock(io);

                const history = try DB.ArrayList(.read_write).init(self.core.db.rootCursor());
                try history.appendContext(.{ .slot = try history.getSlot(-1) }, Ctx{ .core = &self.core, .io = io, .allocator = allocator, .opts = opts });
            }
        }

        pub fn isBare(self: *@This(), io: std.Io, allocator: std.mem.Allocator) !bool {
            var moment = try self.core.latestMoment();
            return State(.read_only).isBare(.{ .core = &self.core, .extra = .{ .moment = &moment } }, io, allocator);
        }

        fn requireWorktree(self: *@This(), io: std.Io, allocator: std.mem.Allocator) !void {
            if (try self.isBare(io, allocator)) return error.BareRepository;
        }

        pub fn deinit(self: *Repo(repo_kind, repo_opts), io: std.Io, allocator: std.mem.Allocator) void {
            switch (repo_kind) {
                .git => {
                    allocator.free(self.core.cwd_path);
                    self.core.cwd.close(io);
                    allocator.free(self.core.work_path);
                    self.core.work_dir.close(io);
                    self.core.repo_dir.close(io);
                    if (self.core.global_config_path) |path| allocator.free(path);
                    if (self.core.temp_path) |path| allocator.free(path);
                },
                .xit => {
                    allocator.free(self.core.cwd_path);
                    self.core.cwd.close(io);
                    allocator.free(self.core.work_path);
                    self.core.work_dir.close(io);
                    self.core.repo_dir.close(io);
                    if (self.core.global_config_path) |path| allocator.free(path);
                    if (self.core.temp_path) |path| allocator.free(path);
                    self.core.db_file.close(io);
                    self.core.segment_files.deinit(io);
                    if (self.core.reader_lock_file) |file| file.close(io);
                    if (DB != void) {
                        self.core.db.core.memory.buffer.deinit();
                        allocator.destroy(self.core.db.core.memory.buffer);
                    }
                },
            }
        }

        pub fn commit(
            self: *Repo(repo_kind, repo_opts),
            io: std.Io,
            allocator: std.mem.Allocator,
            metadata: obj.CommitMetadata(repo_opts.hash),
        ) ![hash.hexLen(repo_opts.hash)]u8 {
            try self.requireWorktree(io, allocator);
            switch (repo_kind) {
                .git => return try obj.writeCommitAtHead(repo_kind, repo_opts, .{ .core = &self.core, .extra = .{} }, io, allocator, metadata),
                .xit => {
                    var result: [hash.hexLen(repo_opts.hash)]u8 = undefined;

                    const Ctx = struct {
                        core: *Repo(repo_kind, repo_opts).Core,
                        io: std.Io,
                        allocator: std.mem.Allocator,
                        metadata: obj.CommitMetadata(repo_opts.hash),
                        result: *[hash.hexLen(repo_opts.hash)]u8,

                        pub fn run(ctx: @This(), cursor: *DB.Cursor(.read_write)) !void {
                            var moment = try DB.HashMap(.read_write).init(cursor.*);
                            const state = State(.read_write){ .core = ctx.core, .extra = .{ .moment = &moment } };
                            ctx.result.* = try obj.writeCommitAtHead(repo_kind, repo_opts, state, ctx.io, ctx.allocator, ctx.metadata);
                            try un.write(repo_opts, state, std.Io.Timestamp.now(ctx.io, .real).toSeconds(), .{ .commit = try .init(ctx.metadata.message, ctx.result.*, repo_opts.max_read_size) });
                        }
                    };

                    try self.core.db_file.lock(io, .exclusive);
                    defer self.core.db_file.unlock(io);

                    const history = try DB.ArrayList(.read_write).init(self.core.db.rootCursor());
                    try history.appendContext(
                        .{ .slot = try history.getSlot(-1) },
                        Ctx{ .core = &self.core, .io = io, .allocator = allocator, .metadata = metadata, .result = &result },
                    );

                    return result;
                },
            }
        }

        pub fn commitAtRef(
            self: *Repo(repo_kind, repo_opts),
            io: std.Io,
            allocator: std.mem.Allocator,
            metadata: obj.CommitMetadata(repo_opts.hash),
            tree_maybe: ?*obj.Tree,
            ref: rf.Ref,
        ) ![hash.hexLen(repo_opts.hash)]u8 {
            switch (repo_kind) {
                .git => return try obj.writeCommit(repo_kind, repo_opts, .{ .core = &self.core, .extra = .{} }, io, allocator, metadata, tree_maybe, ref),
                .xit => {
                    var result: [hash.hexLen(repo_opts.hash)]u8 = undefined;

                    const Ctx = struct {
                        core: *Repo(repo_kind, repo_opts).Core,
                        io: std.Io,
                        allocator: std.mem.Allocator,
                        metadata: obj.CommitMetadata(repo_opts.hash),
                        tree_maybe: ?*obj.Tree,
                        ref: rf.Ref,
                        result: *[hash.hexLen(repo_opts.hash)]u8,

                        pub fn run(ctx: @This(), cursor: *DB.Cursor(.read_write)) !void {
                            var moment = try DB.HashMap(.read_write).init(cursor.*);
                            const state = State(.read_write){ .core = ctx.core, .extra = .{ .moment = &moment } };
                            ctx.result.* = try obj.writeCommit(repo_kind, repo_opts, state, ctx.io, ctx.allocator, ctx.metadata, ctx.tree_maybe, ctx.ref);
                            try un.write(repo_opts, state, std.Io.Timestamp.now(ctx.io, .real).toSeconds(), .{ .commit = try .init(ctx.metadata.message, ctx.result.*, repo_opts.max_read_size) });
                        }
                    };

                    try self.core.db_file.lock(io, .exclusive);
                    defer self.core.db_file.unlock(io);

                    const history = try DB.ArrayList(.read_write).init(self.core.db.rootCursor());
                    try history.appendContext(
                        .{ .slot = try history.getSlot(-1) },
                        Ctx{ .core = &self.core, .io = io, .allocator = allocator, .metadata = metadata, .tree_maybe = tree_maybe, .ref = ref, .result = &result },
                    );

                    return result;
                },
            }
        }

        pub fn listTags(self: *Repo(repo_kind, repo_opts), io: std.Io, allocator: std.mem.Allocator, start: rf.RefIteratorStart) !rf.RefIterator(repo_kind, repo_opts) {
            var moment = try self.core.latestMoment();
            const state = State(.read_only){ .core = &self.core, .extra = .{ .moment = &moment } };
            return try rf.RefIterator(repo_kind, repo_opts).init(state, io, allocator, .tag, start);
        }

        pub fn addTag(
            self: *Repo(repo_kind, repo_opts),
            io: std.Io,
            allocator: std.mem.Allocator,
            input: tg.AddTagInput,
        ) ![hash.hexLen(repo_opts.hash)]u8 {
            switch (repo_kind) {
                .git => return try tg.add(repo_kind, repo_opts, .{ .core = &self.core, .extra = .{} }, io, allocator, input),
                .xit => {
                    var result: [hash.hexLen(repo_opts.hash)]u8 = undefined;

                    const Ctx = struct {
                        core: *Repo(repo_kind, repo_opts).Core,
                        io: std.Io,
                        allocator: std.mem.Allocator,
                        input: tg.AddTagInput,
                        result: *[hash.hexLen(repo_opts.hash)]u8,

                        pub fn run(ctx: @This(), cursor: *DB.Cursor(.read_write)) !void {
                            var moment = try DB.HashMap(.read_write).init(cursor.*);
                            const state = State(.read_write){ .core = ctx.core, .extra = .{ .moment = &moment } };
                            ctx.result.* = try tg.add(repo_kind, repo_opts, state, ctx.io, ctx.allocator, ctx.input);
                            try un.write(repo_opts, state, std.Io.Timestamp.now(ctx.io, .real).toSeconds(), .{ .tag = .{ .action = .{ .add = ctx.input } } });
                        }
                    };

                    try self.core.db_file.lock(io, .exclusive);
                    defer self.core.db_file.unlock(io);

                    const history = try DB.ArrayList(.read_write).init(self.core.db.rootCursor());
                    try history.appendContext(
                        .{ .slot = try history.getSlot(-1) },
                        Ctx{ .core = &self.core, .io = io, .allocator = allocator, .input = input, .result = &result },
                    );

                    return result;
                },
            }
        }

        pub fn removeTag(self: *Repo(repo_kind, repo_opts), io: std.Io, input: tg.RemoveTagInput) !void {
            switch (repo_kind) {
                .git => try tg.remove(repo_kind, repo_opts, .{ .core = &self.core, .extra = .{} }, io, input),
                .xit => {
                    const Ctx = struct {
                        core: *Repo(repo_kind, repo_opts).Core,
                        io: std.Io,
                        input: tg.RemoveTagInput,

                        pub fn run(ctx: @This(), cursor: *DB.Cursor(.read_write)) !void {
                            var moment = try DB.HashMap(.read_write).init(cursor.*);
                            const state = State(.read_write){ .core = ctx.core, .extra = .{ .moment = &moment } };
                            try tg.remove(repo_kind, repo_opts, state, ctx.io, ctx.input);
                            try un.write(repo_opts, state, std.Io.Timestamp.now(ctx.io, .real).toSeconds(), .{ .tag = .{ .action = .{ .remove = ctx.input } } });
                        }
                    };

                    try self.core.db_file.lock(io, .exclusive);
                    defer self.core.db_file.unlock(io);

                    const history = try DB.ArrayList(.read_write).init(self.core.db.rootCursor());
                    try history.appendContext(
                        .{ .slot = try history.getSlot(-1) },
                        Ctx{ .core = &self.core, .io = io, .input = input },
                    );
                },
            }
        }

        pub fn add(
            self: *Repo(repo_kind, repo_opts),
            io: std.Io,
            allocator: std.mem.Allocator,
            paths: []const []const u8,
        ) !void {
            try self.requireWorktree(io, allocator);
            var arena = std.heap.ArenaAllocator.init(allocator);
            defer arena.deinit();

            const normalized_paths = try fs.normalizePaths(&arena, allocator, self.core.work_path, self.core.cwd_path, paths);

            switch (repo_kind) {
                .git => {
                    var lock = try fs.LockFile.init(io, self.core.repo_dir, "index");
                    defer lock.deinit(io);

                    const state = State(.read_write){ .core = &self.core, .extra = .{ .lock_file_maybe = lock.lock_file } };
                    try work.addPaths(repo_kind, repo_opts, state, io, allocator, normalized_paths);

                    lock.success = true;
                },
                .xit => {
                    const Ctx = struct {
                        core: *Repo(repo_kind, repo_opts).Core,
                        io: std.Io,
                        allocator: std.mem.Allocator,
                        paths: []const []const u8,

                        pub fn run(ctx: @This(), cursor: *DB.Cursor(.read_write)) !void {
                            var moment = try DB.HashMap(.read_write).init(cursor.*);
                            const state = State(.read_write){ .core = ctx.core, .extra = .{ .moment = &moment } };
                            try work.addPaths(repo_kind, repo_opts, state, ctx.io, ctx.allocator, ctx.paths);
                            try un.write(repo_opts, state, std.Io.Timestamp.now(ctx.io, .real).toSeconds(), .{ .add = .{ .paths = ctx.paths } });
                        }
                    };

                    try self.core.db_file.lock(io, .exclusive);
                    defer self.core.db_file.unlock(io);

                    const history = try DB.ArrayList(.read_write).init(self.core.db.rootCursor());
                    try history.appendContext(
                        .{ .slot = try history.getSlot(-1) },
                        Ctx{ .core = &self.core, .io = io, .allocator = allocator, .paths = normalized_paths },
                    );
                },
            }
        }

        pub fn unadd(
            self: *Repo(repo_kind, repo_opts),
            io: std.Io,
            allocator: std.mem.Allocator,
            paths: []const []const u8,
            opts: work.UnaddOptions,
        ) !void {
            try self.requireWorktree(io, allocator);
            var arena = std.heap.ArenaAllocator.init(allocator);
            defer arena.deinit();

            const normalized_paths = try fs.normalizePaths(&arena, allocator, self.core.work_path, self.core.cwd_path, paths);

            switch (repo_kind) {
                .git => {
                    var lock = try fs.LockFile.init(io, self.core.repo_dir, "index");
                    defer lock.deinit(io);

                    const state = State(.read_write){ .core = &self.core, .extra = .{ .lock_file_maybe = lock.lock_file } };
                    try work.unaddPaths(repo_kind, repo_opts, state, io, allocator, normalized_paths, opts);

                    lock.success = true;
                },
                .xit => {
                    const Ctx = struct {
                        core: *Repo(repo_kind, repo_opts).Core,
                        io: std.Io,
                        allocator: std.mem.Allocator,
                        paths: []const []const u8,
                        opts: work.UnaddOptions,

                        pub fn run(ctx: @This(), cursor: *DB.Cursor(.read_write)) !void {
                            var moment = try DB.HashMap(.read_write).init(cursor.*);
                            const state = State(.read_write){ .core = ctx.core, .extra = .{ .moment = &moment } };
                            try work.unaddPaths(repo_kind, repo_opts, state, ctx.io, ctx.allocator, ctx.paths, ctx.opts);
                            try un.write(repo_opts, state, std.Io.Timestamp.now(ctx.io, .real).toSeconds(), .{ .unadd = .{ .paths = ctx.paths } });
                        }
                    };

                    try self.core.db_file.lock(io, .exclusive);
                    defer self.core.db_file.unlock(io);

                    const history = try DB.ArrayList(.read_write).init(self.core.db.rootCursor());
                    try history.appendContext(
                        .{ .slot = try history.getSlot(-1) },
                        Ctx{ .core = &self.core, .io = io, .allocator = allocator, .paths = normalized_paths, .opts = opts },
                    );
                },
            }
        }

        pub fn untrack(
            self: *Repo(repo_kind, repo_opts),
            io: std.Io,
            allocator: std.mem.Allocator,
            paths: []const []const u8,
            opts: work.UntrackOptions,
        ) !void {
            try self.remove(io, allocator, paths, .{
                .force = opts.force,
                .recursive = opts.recursive,
                .update_work_dir = false,
            });
        }

        pub fn remove(
            self: *Repo(repo_kind, repo_opts),
            io: std.Io,
            allocator: std.mem.Allocator,
            paths: []const []const u8,
            opts: work.RemoveOptions,
        ) !void {
            try self.requireWorktree(io, allocator);
            var arena = std.heap.ArenaAllocator.init(allocator);
            defer arena.deinit();

            const normalized_paths = try fs.normalizePaths(&arena, allocator, self.core.work_path, self.core.cwd_path, paths);

            switch (repo_kind) {
                .git => {
                    var lock = try fs.LockFile.init(io, self.core.repo_dir, "index");
                    defer lock.deinit(io);

                    const state = State(.read_write){ .core = &self.core, .extra = .{ .lock_file_maybe = lock.lock_file } };
                    try work.removePaths(repo_kind, repo_opts, state, io, allocator, normalized_paths, opts);

                    lock.success = true;
                },
                .xit => {
                    const Ctx = struct {
                        core: *Repo(repo_kind, repo_opts).Core,
                        io: std.Io,
                        allocator: std.mem.Allocator,
                        paths: []const []const u8,
                        opts: work.RemoveOptions,

                        pub fn run(ctx: @This(), cursor: *DB.Cursor(.read_write)) !void {
                            var moment = try DB.HashMap(.read_write).init(cursor.*);
                            const state = State(.read_write){ .core = ctx.core, .extra = .{ .moment = &moment } };
                            try work.removePaths(repo_kind, repo_opts, state, ctx.io, ctx.allocator, ctx.paths, ctx.opts);
                            try un.write(repo_opts, state, std.Io.Timestamp.now(ctx.io, .real).toSeconds(), .{ .rm = .{ .paths = ctx.paths, .opts = ctx.opts } });
                        }
                    };

                    try self.core.db_file.lock(io, .exclusive);
                    defer self.core.db_file.unlock(io);

                    const history = try DB.ArrayList(.read_write).init(self.core.db.rootCursor());
                    try history.appendContext(
                        .{ .slot = try history.getSlot(-1) },
                        Ctx{ .core = &self.core, .io = io, .allocator = allocator, .paths = normalized_paths, .opts = opts },
                    );
                },
            }
        }

        pub fn status(self: *Repo(repo_kind, repo_opts), io: std.Io, allocator: std.mem.Allocator) !work.Status(repo_kind, repo_opts) {
            try self.requireWorktree(io, allocator);
            var moment = try self.core.latestMoment();
            const state = State(.read_only){ .core = &self.core, .extra = .{ .moment = &moment } };
            return try work.Status(repo_kind, repo_opts).init(state, io, allocator);
        }

        pub fn filePair(
            self: *Repo(repo_kind, repo_opts),
            io: std.Io,
            allocator: std.mem.Allocator,
            path: []const u8,
            status_kind: work.StatusKind,
            stat: *work.Status(repo_kind, repo_opts),
        ) !df.LineIteratorPair(repo_kind, repo_opts) {
            try self.requireWorktree(io, allocator);
            var moment = try self.core.latestMoment();
            const state = State(.read_only){ .core = &self.core, .extra = .{ .moment = &moment } };
            return try df.LineIteratorPair(repo_kind, repo_opts).init(state, io, allocator, path, status_kind, stat);
        }

        pub fn filePairs(
            self: *Repo(repo_kind, repo_opts),
            io: std.Io,
            allocator: std.mem.Allocator,
            diff_opts: df.DiffOptions(repo_kind, repo_opts),
        ) !df.FileIterator(repo_kind, repo_opts) {
            if (diff_opts != .tree) try self.requireWorktree(io, allocator);
            var moment = try self.core.latestMoment();
            const state = State(.read_only){ .core = &self.core, .extra = .{ .moment = &moment } };
            return try df.FileIterator(repo_kind, repo_opts).init(state, io, allocator, diff_opts);
        }

        pub fn treeDiff(
            self: *Repo(repo_kind, repo_opts),
            io: std.Io,
            allocator: std.mem.Allocator,
            old_oid_maybe: ?*const [hash.hexLen(repo_opts.hash)]u8,
            new_oid_maybe: ?*const [hash.hexLen(repo_opts.hash)]u8,
        ) !tr.TreeDiff(repo_kind, repo_opts) {
            var moment = try self.core.latestMoment();
            const state = State(.read_only){ .core = &self.core, .extra = .{ .moment = &moment } };
            var tree_diff = tr.TreeDiff(repo_kind, repo_opts).init(allocator);
            errdefer tree_diff.deinit();
            try tree_diff.compare(state, io, old_oid_maybe, new_oid_maybe, null);
            return tree_diff;
        }

        pub fn head(self: *Repo(repo_kind, repo_opts), io: std.Io, buffer: []u8) !rf.RefOrOid(repo_opts.hash) {
            var moment = try self.core.latestMoment();
            const state = State(.read_only){ .core = &self.core, .extra = .{ .moment = &moment } };
            return try rf.readHead(repo_kind, repo_opts, state, io, buffer) orelse return error.HeadNotFound;
        }

        pub fn readRef(self: *Repo(repo_kind, repo_opts), io: std.Io, ref: rf.Ref) !?[hash.hexLen(repo_opts.hash)]u8 {
            var moment = try self.core.latestMoment();
            const state = State(.read_only){ .core = &self.core, .extra = .{ .moment = &moment } };
            return try rf.readRecur(repo_kind, repo_opts, state, io, .{ .ref = ref });
        }

        /// returns stored depth and stats against the target's first parent, or null if absent.
        /// line counts are mutually exclusive and exclude binary changes.
        pub fn commitStats(
            self: *Repo(.xit, repo_opts),
            io: std.Io,
            allocator: std.mem.Allocator,
            target: rf.RefOrOid(repo_opts.hash),
        ) !?patch.CommitStats {
            var moment = try self.core.latestMoment();
            const state = Repo(.xit, repo_opts).State(.read_only){ .core = &self.core, .extra = .{ .moment = &moment } };
            if (target == .ref) switch (target.ref.kind) {
                .head, .tag => {},
                else => return error.UnsupportedRefKind,
            };
            const oid = (try rf.readRecurExisting(.xit, repo_opts, state, io, target)) orelse return null;
            if (try patch.readCommitStats(repo_opts, &moment, &oid)) |stats| return stats;

            // annotated tags use their target commit's summary.
            var commit_object = try obj.Object(.xit, repo_opts).initCommit(state, io, allocator, &oid);
            defer commit_object.deinit();
            return try patch.readCommitStats(repo_opts, &moment, &commit_object.oid);
        }

        pub fn listBranches(self: *Repo(repo_kind, repo_opts), io: std.Io, allocator: std.mem.Allocator, start: rf.RefIteratorStart) !rf.RefIterator(repo_kind, repo_opts) {
            var moment = try self.core.latestMoment();
            const state = State(.read_only){ .core = &self.core, .extra = .{ .moment = &moment } };
            return try rf.RefIterator(repo_kind, repo_opts).init(state, io, allocator, .head, start);
        }

        pub fn addBranch(self: *Repo(repo_kind, repo_opts), io: std.Io, input: bch.AddBranchInput) !void {
            switch (repo_kind) {
                .git => try bch.add(repo_kind, repo_opts, .{ .core = &self.core, .extra = .{} }, io, input),
                .xit => {
                    const Ctx = struct {
                        core: *Repo(repo_kind, repo_opts).Core,
                        io: std.Io,
                        input: bch.AddBranchInput,

                        pub fn run(ctx: @This(), cursor: *DB.Cursor(.read_write)) !void {
                            var moment = try DB.HashMap(.read_write).init(cursor.*);
                            const state = State(.read_write){ .core = ctx.core, .extra = .{ .moment = &moment } };
                            try bch.add(repo_kind, repo_opts, state, ctx.io, ctx.input);
                            try un.write(repo_opts, state, std.Io.Timestamp.now(ctx.io, .real).toSeconds(), .{ .branch = .{ .action = .{ .add = ctx.input } } });
                        }
                    };

                    try self.core.db_file.lock(io, .exclusive);
                    defer self.core.db_file.unlock(io);

                    const history = try DB.ArrayList(.read_write).init(self.core.db.rootCursor());
                    try history.appendContext(
                        .{ .slot = try history.getSlot(-1) },
                        Ctx{ .core = &self.core, .io = io, .input = input },
                    );
                },
            }
        }

        pub fn removeBranch(self: *Repo(repo_kind, repo_opts), io: std.Io, input: bch.RemoveBranchInput) !void {
            switch (repo_kind) {
                .git => try bch.remove(repo_kind, repo_opts, .{ .core = &self.core, .extra = .{} }, io, input),
                .xit => {
                    const Ctx = struct {
                        core: *Repo(repo_kind, repo_opts).Core,
                        io: std.Io,
                        input: bch.RemoveBranchInput,

                        pub fn run(ctx: @This(), cursor: *DB.Cursor(.read_write)) !void {
                            var moment = try DB.HashMap(.read_write).init(cursor.*);
                            const state = State(.read_write){ .core = ctx.core, .extra = .{ .moment = &moment } };
                            try bch.remove(repo_kind, repo_opts, state, ctx.io, ctx.input);
                            try un.write(repo_opts, state, std.Io.Timestamp.now(ctx.io, .real).toSeconds(), .{ .branch = .{ .action = .{ .remove = ctx.input } } });
                        }
                    };

                    try self.core.db_file.lock(io, .exclusive);
                    defer self.core.db_file.unlock(io);

                    const history = try DB.ArrayList(.read_write).init(self.core.db.rootCursor());
                    try history.appendContext(
                        .{ .slot = try history.getSlot(-1) },
                        Ctx{ .core = &self.core, .io = io, .input = input },
                    );
                },
            }
        }

        pub fn switchDir(
            self: *Repo(repo_kind, repo_opts),
            io: std.Io,
            allocator: std.mem.Allocator,
            input: work.SwitchInput(repo_opts.hash),
        ) !work.Switch(repo_kind, repo_opts) {
            try self.requireWorktree(io, allocator);
            switch (repo_kind) {
                .git => return try work.Switch(repo_kind, repo_opts).init(.{ .core = &self.core, .extra = .{} }, io, allocator, input),
                .xit => {
                    var result: work.Switch(repo_kind, repo_opts) = undefined;

                    const Ctx = struct {
                        core: *Repo(repo_kind, repo_opts).Core,
                        io: std.Io,
                        allocator: std.mem.Allocator,
                        input: work.SwitchInput(repo_opts.hash),
                        result: *work.Switch(repo_kind, repo_opts),

                        pub fn run(ctx: @This(), cursor: *DB.Cursor(.read_write)) !void {
                            var moment = try DB.HashMap(.read_write).init(cursor.*);
                            const state = State(.read_write){ .core = ctx.core, .extra = .{ .moment = &moment } };
                            ctx.result.* = try work.Switch(repo_kind, repo_opts).init(state, ctx.io, ctx.allocator, ctx.input);
                            try un.write(repo_opts, state, std.Io.Timestamp.now(ctx.io, .real).toSeconds(), .{ .switch_dir = ctx.input });
                        }
                    };

                    try self.core.db_file.lock(io, .exclusive);
                    defer self.core.db_file.unlock(io);

                    const history = try DB.ArrayList(.read_write).init(self.core.db.rootCursor());
                    try history.appendContext(
                        .{ .slot = try history.getSlot(-1) },
                        Ctx{ .core = &self.core, .io = io, .allocator = allocator, .input = input, .result = &result },
                    );

                    return result;
                },
            }
        }

        pub fn reset(
            self: *Repo(repo_kind, repo_opts),
            io: std.Io,
            allocator: std.mem.Allocator,
            input: work.ResetInput(repo_opts.hash),
        ) !work.Switch(repo_kind, repo_opts) {
            return try self.switchDir(io, allocator, .{
                .kind = .reset,
                .target = input.target,
                .update_work_dir = false,
                .force = input.force,
            });
        }

        pub fn resetDir(
            self: *Repo(repo_kind, repo_opts),
            io: std.Io,
            allocator: std.mem.Allocator,
            input: work.ResetInput(repo_opts.hash),
        ) !work.Switch(repo_kind, repo_opts) {
            return try self.switchDir(io, allocator, .{
                .kind = .reset,
                .target = input.target,
                .update_work_dir = true,
                .force = input.force,
            });
        }

        pub fn resetAdd(self: *Repo(repo_kind, repo_opts), io: std.Io, target: rf.RefOrOid(repo_opts.hash)) !void {
            switch (repo_kind) {
                .git => switch (target) {
                    .ref => try rf.replaceHead(repo_kind, repo_opts, .{ .core = &self.core, .extra = .{} }, io, target),
                    .oid => |oid| try rf.updateHead(repo_kind, repo_opts, .{ .core = &self.core, .extra = .{} }, io, oid),
                },
                .xit => {
                    // update HEAD
                    const Ctx = struct {
                        core: *Repo(repo_kind, repo_opts).Core,
                        io: std.Io,
                        target: rf.RefOrOid(repo_opts.hash),

                        pub fn run(ctx: @This(), cursor: *DB.Cursor(.read_write)) !void {
                            var moment = try DB.HashMap(.read_write).init(cursor.*);
                            const state = State(.read_write){ .core = ctx.core, .extra = .{ .moment = &moment } };
                            switch (ctx.target) {
                                .ref => try rf.replaceHead(repo_kind, repo_opts, state, ctx.io, ctx.target),
                                .oid => |oid| try rf.updateHead(repo_kind, repo_opts, state, ctx.io, oid),
                            }
                            try un.write(repo_opts, state, std.Io.Timestamp.now(ctx.io, .real).toSeconds(), .{ .reset_add = .{ .target = ctx.target } });
                        }
                    };

                    try self.core.db_file.lock(io, .exclusive);
                    defer self.core.db_file.unlock(io);

                    const history = try DB.ArrayList(.read_write).init(self.core.db.rootCursor());
                    try history.appendContext(
                        .{ .slot = try history.getSlot(-1) },
                        Ctx{ .core = &self.core, .io = io, .target = target },
                    );
                },
            }
        }

        pub fn restore(self: *Repo(repo_kind, repo_opts), io: std.Io, allocator: std.mem.Allocator, path: []const u8) !void {
            try self.requireWorktree(io, allocator);
            var moment = try self.core.latestMoment();
            const state = State(.read_only){ .core = &self.core, .extra = .{ .moment = &moment } };
            const rel_path = try fs.relativePath(allocator, self.core.work_path, self.core.cwd_path, path);
            defer allocator.free(rel_path);
            const path_parts = try fs.splitPath(allocator, rel_path);
            defer allocator.free(path_parts);
            try work.restore(repo_kind, repo_opts, state, io, allocator, path_parts);
        }

        pub fn log(
            self: *Repo(repo_kind, repo_opts),
            io: std.Io,
            allocator: std.mem.Allocator,
            options: obj.LogOptions(repo_opts.hash),
        ) !obj.ObjectIterator(repo_kind, repo_opts) {
            var moment = try self.core.latestMoment();
            const state = State(.read_only){ .core = &self.core, .extra = .{ .moment = &moment } };
            var iter = try obj.ObjectIterator(repo_kind, repo_opts).init(state, io, allocator, .{
                .kind = .commit,
                .first_parent = options.first_parent,
            });
            errdefer iter.deinit();

            const start_oids = options.start_oids orelse if (try rf.readHeadRecurMaybe(repo_kind, repo_opts, state, io)) |head_oid| &.{head_oid} else &.{};
            for (start_oids) |*start_oid| {
                try iter.include(start_oid);
            }

            return iter;
        }

        pub fn merge(
            self: *Repo(repo_kind, repo_opts),
            io: std.Io,
            allocator: std.mem.Allocator,
            input: mrg.MergeInput(repo_opts.hash),
            progress_ctx_maybe: ?repo_opts.ProgressCtx,
        ) !mrg.Merge(repo_kind, repo_opts) {
            try self.requireWorktree(io, allocator);
            return self.mergeAtRefOrHead(io, allocator, input, null, progress_ctx_maybe);
        }

        pub fn mergeAtRef(
            self: *Repo(repo_kind, repo_opts),
            io: std.Io,
            allocator: std.mem.Allocator,
            input: mrg.MergeInput(repo_opts.hash),
            ref: rf.Ref,
            progress_ctx_maybe: ?repo_opts.ProgressCtx,
        ) !mrg.Merge(repo_kind, repo_opts) {
            return self.mergeAtRefOrHead(io, allocator, input, ref, progress_ctx_maybe);
        }

        fn mergeAtRefOrHead(
            self: *Repo(repo_kind, repo_opts),
            io: std.Io,
            allocator: std.mem.Allocator,
            input: mrg.MergeInput(repo_opts.hash),
            ref_maybe: ?rf.Ref,
            progress_ctx_maybe: ?repo_opts.ProgressCtx,
        ) !mrg.Merge(repo_kind, repo_opts) {
            switch (repo_kind) {
                .git => return try mrg.Merge(repo_kind, repo_opts).init(.{ .core = &self.core, .extra = .{} }, io, allocator, input, ref_maybe, progress_ctx_maybe),
                .xit => {
                    var merge_result: mrg.Merge(repo_kind, repo_opts) = undefined;

                    const Ctx = struct {
                        core: *Repo(repo_kind, repo_opts).Core,
                        io: std.Io,
                        allocator: std.mem.Allocator,
                        input: mrg.MergeInput(repo_opts.hash),
                        ref_maybe: ?rf.Ref,
                        merge_result: *mrg.Merge(repo_kind, repo_opts),
                        progress_ctx_maybe: ?repo_opts.ProgressCtx,

                        pub fn run(ctx: @This(), cursor: *DB.Cursor(.read_write)) !void {
                            var moment = try DB.HashMap(.read_write).init(cursor.*);
                            const state = State(.read_write){ .core = ctx.core, .extra = .{ .moment = &moment } };

                            ctx.merge_result.* = try mrg.Merge(repo_kind, repo_opts).init(state, ctx.io, ctx.allocator, ctx.input, ctx.ref_maybe, ctx.progress_ctx_maybe);
                            if (ctx.input.dry_run) return error.CancelTransaction;

                            const oid: ?[hash.hexLen(repo_opts.hash)]u8 = switch (ctx.merge_result.result) {
                                .success => |result| result.oid,
                                // no need to make a new transaction if nothing was done
                                .clean, .nothing => return error.CancelTransaction,
                                .fast_forward => if (ctx.ref_maybe) |ref|
                                    try rf.readRecur(repo_kind, repo_opts, state.readOnly(), ctx.io, .{ .ref = ref })
                                else
                                    try rf.readHeadRecurMaybe(repo_kind, repo_opts, state.readOnly(), ctx.io),
                                // mergeAtRef does not store conflict state
                                .conflict => if (ctx.ref_maybe != null) return error.CancelTransaction else null,
                            };

                            try un.write(repo_opts, state, std.Io.Timestamp.now(ctx.io, .real).toSeconds(), .{ .merge = .{
                                .kind = ctx.input.kind,
                                .action = ctx.input.action,
                                .oid = oid,
                            } });
                        }
                    };

                    try self.core.db_file.lock(io, .exclusive);
                    defer self.core.db_file.unlock(io);

                    const history = try DB.ArrayList(.read_write).init(self.core.db.rootCursor());
                    history.appendContext(
                        .{ .slot = try history.getSlot(-1) },
                        Ctx{ .core = &self.core, .io = io, .allocator = allocator, .input = input, .ref_maybe = ref_maybe, .progress_ctx_maybe = progress_ctx_maybe, .merge_result = &merge_result },
                    ) catch |err| switch (err) {
                        error.CancelTransaction => {},
                        else => |e| return e,
                    };

                    return merge_result;
                },
            }
        }

        pub fn listConfig(self: *Repo(repo_kind, repo_opts), io: std.Io, allocator: std.mem.Allocator) !cfg.Config(repo_kind, repo_opts) {
            var moment = try self.core.latestMoment();
            const state = State(.read_only){ .core = &self.core, .extra = .{ .moment = &moment } };
            return try cfg.Config(repo_kind, repo_opts).init(state, io, allocator);
        }

        pub fn addConfig(self: *Repo(repo_kind, repo_opts), io: std.Io, allocator: std.mem.Allocator, input: cfg.AddConfigInput) !void {
            var config = try self.listConfig(io, allocator);
            defer config.deinit();

            switch (repo_kind) {
                .git => {
                    var lock = try fs.LockFile.init(io, self.core.repo_dir, "config");
                    defer lock.deinit(io);

                    try config.add(.{ .core = &self.core, .extra = .{ .lock_file_maybe = lock.lock_file } }, io, input);

                    lock.success = true;
                },
                .xit => {
                    const Ctx = struct {
                        core: *Repo(repo_kind, repo_opts).Core,
                        io: std.Io,
                        config: *cfg.Config(repo_kind, repo_opts),
                        input: cfg.AddConfigInput,

                        pub fn run(ctx: @This(), cursor: *DB.Cursor(.read_write)) !void {
                            var moment = try DB.HashMap(.read_write).init(cursor.*);
                            const state = State(.read_write){ .core = ctx.core, .extra = .{ .moment = &moment } };
                            try ctx.config.add(state, ctx.io, ctx.input);
                            try un.write(repo_opts, state, std.Io.Timestamp.now(ctx.io, .real).toSeconds(), .{ .config = .{ .action = .{ .add = ctx.input } } });
                        }
                    };

                    try self.core.db_file.lock(io, .exclusive);
                    defer self.core.db_file.unlock(io);

                    const history = try DB.ArrayList(.read_write).init(self.core.db.rootCursor());
                    try history.appendContext(
                        .{ .slot = try history.getSlot(-1) },
                        Ctx{ .core = &self.core, .io = io, .config = &config, .input = input },
                    );
                },
            }
        }

        pub fn removeConfig(self: *Repo(repo_kind, repo_opts), io: std.Io, allocator: std.mem.Allocator, input: cfg.RemoveConfigInput) !void {
            var config = try self.listConfig(io, allocator);
            defer config.deinit();

            switch (repo_kind) {
                .git => {
                    var lock = try fs.LockFile.init(io, self.core.repo_dir, "config");
                    defer lock.deinit(io);

                    try config.remove(.{ .core = &self.core, .extra = .{ .lock_file_maybe = lock.lock_file } }, io, input);

                    lock.success = true;
                },
                .xit => {
                    const Ctx = struct {
                        core: *Repo(repo_kind, repo_opts).Core,
                        config: *cfg.Config(repo_kind, repo_opts),
                        io: std.Io,
                        input: cfg.RemoveConfigInput,

                        pub fn run(ctx: @This(), cursor: *DB.Cursor(.read_write)) !void {
                            var moment = try DB.HashMap(.read_write).init(cursor.*);
                            const state = State(.read_write){ .core = ctx.core, .extra = .{ .moment = &moment } };
                            try ctx.config.remove(state, ctx.io, ctx.input);
                            try un.write(repo_opts, state, std.Io.Timestamp.now(ctx.io, .real).toSeconds(), .{ .config = .{ .action = .{ .remove = ctx.input } } });
                        }
                    };

                    try self.core.db_file.lock(io, .exclusive);
                    defer self.core.db_file.unlock(io);

                    const history = try DB.ArrayList(.read_write).init(self.core.db.rootCursor());
                    try history.appendContext(
                        .{ .slot = try history.getSlot(-1) },
                        Ctx{ .core = &self.core, .config = &config, .io = io, .input = input },
                    );
                },
            }
        }

        pub fn setMergeAlgorithm(
            self: *Repo(.xit, repo_opts),
            io: std.Io,
            allocator: std.mem.Allocator,
            merge_algo: mrg.MergeAlgorithm,
        ) !void {
            const Ctx = struct {
                core: *Repo(repo_kind, repo_opts).Core,
                io: std.Io,
                allocator: std.mem.Allocator,
                merge_algo: mrg.MergeAlgorithm,

                pub fn run(ctx: @This(), cursor: *DB.Cursor(.read_write)) !void {
                    var moment = try DB.HashMap(.read_write).init(cursor.*);
                    const state = State(.read_write){ .core = ctx.core, .extra = .{ .moment = &moment } };

                    var config = try cfg.Config(.xit, repo_opts).init(state.readOnly(), ctx.io, ctx.allocator);
                    defer config.deinit();

                    const merge_algo_str = switch (ctx.merge_algo) {
                        .diff3 => "diff3",
                        .patch => "patch",
                    };

                    if (config.sections.get("merge")) |merge_section| {
                        if (merge_section.get("algorithm")) |algo| {
                            if (std.mem.eql(u8, merge_algo_str, algo)) {
                                return error.CancelTransaction;
                            }
                        }
                    }

                    try config.add(state, ctx.io, .{ .name = "merge.algorithm", .value = merge_algo_str });

                    switch (ctx.merge_algo) {
                        .diff3 => try un.write(repo_opts, state, std.Io.Timestamp.now(ctx.io, .real).toSeconds(), .{ .patch = .{ .status = .off } }),
                        .patch => try un.write(repo_opts, state, std.Io.Timestamp.now(ctx.io, .real).toSeconds(), .{ .patch = .{ .status = .on } }),
                    }
                }
            };

            try self.core.db_file.lock(io, .exclusive);
            defer self.core.db_file.unlock(io);

            const history = try DB.ArrayList(.read_write).init(self.core.db.rootCursor());
            history.appendContext(
                .{ .slot = try history.getSlot(-1) },
                Ctx{ .core = &self.core, .io = io, .allocator = allocator, .merge_algo = merge_algo },
            ) catch |err| switch (err) {
                error.CancelTransaction => {},
                else => |e| return e,
            };
        }

        pub fn patchAll(
            self: *Repo(.xit, repo_opts),
            io: std.Io,
            allocator: std.mem.Allocator,
            progress_ctx_maybe: ?repo_opts.ProgressCtx,
        ) !void {
            const Ctx = struct {
                core: *Repo(repo_kind, repo_opts).Core,
                io: std.Io,
                allocator: std.mem.Allocator,
                progress_ctx_maybe: ?repo_opts.ProgressCtx,

                pub fn run(ctx: @This(), cursor: *DB.Cursor(.read_write)) !void {
                    var moment = try DB.HashMap(.read_write).init(cursor.*);
                    const state = State(.read_write){ .core = ctx.core, .extra = .{ .moment = &moment } };

                    {
                        var config = try cfg.Config(.xit, repo_opts).init(state.readOnly(), ctx.io, ctx.allocator);
                        defer config.deinit();
                        try config.add(state, ctx.io, .{ .name = "merge.algorithm", .value = "patch" });
                    }

                    // every ref is a tip
                    var tips: std.ArrayList([hash.hexLen(repo_opts.hash)]u8) = .empty;
                    defer tips.deinit(ctx.allocator);
                    var ref_iter = try rf.AllRefIterator(repo_kind, repo_opts).init(state.readOnly(), ctx.allocator);
                    defer ref_iter.deinit();
                    while (try ref_iter.next()) |ref| {
                        if (try rf.readRecur(repo_kind, repo_opts, state.readOnly(), ctx.io, .{ .ref = ref })) |oid| try tips.append(ctx.allocator, oid);
                    }

                    try patch.writePatches(repo_opts, state, ctx.io, ctx.allocator, tips.items, ctx.progress_ctx_maybe);

                    try un.write(repo_opts, state, std.Io.Timestamp.now(ctx.io, .real).toSeconds(), .{ .patch = .{ .status = .all } });
                }
            };

            try self.core.db_file.lock(io, .exclusive);
            defer self.core.db_file.unlock(io);

            const history = try DB.ArrayList(.read_write).init(self.core.db.rootCursor());
            try history.appendContext(
                .{ .slot = try history.getSlot(-1) },
                Ctx{ .core = &self.core, .io = io, .allocator = allocator, .progress_ctx_maybe = progress_ctx_maybe },
            );
        }

        pub fn listRemotes(self: *Repo(repo_kind, repo_opts), io: std.Io, allocator: std.mem.Allocator) !cfg.RemoteConfig {
            var config = try self.listConfig(io, allocator);
            defer config.deinit();
            return try cfg.RemoteConfig.init(repo_kind, repo_opts, &config, allocator);
        }

        pub fn addRemote(
            self: *Repo(repo_kind, repo_opts),
            io: std.Io,
            allocator: std.mem.Allocator,
            input: cfg.AddConfigInput,
        ) !void {
            if (!net.validateUrl(io, self.core.cwd, input.value)) {
                return error.InvalidRemoteUrl;
            }

            switch (repo_kind) {
                .git => {
                    var lock = try fs.LockFile.init(io, self.core.repo_dir, "config");
                    defer lock.deinit(io);

                    try net.Remote(repo_kind, repo_opts).addConfig(
                        .{ .core = &self.core, .extra = .{ .lock_file_maybe = lock.lock_file } },
                        io,
                        allocator,
                        input.name,
                        input.value,
                        null,
                    );

                    lock.success = true;
                },
                .xit => {
                    const Ctx = struct {
                        core: *Repo(repo_kind, repo_opts).Core,
                        io: std.Io,
                        allocator: std.mem.Allocator,
                        input: cfg.AddConfigInput,

                        pub fn run(ctx: @This(), cursor: *DB.Cursor(.read_write)) !void {
                            var moment = try DB.HashMap(.read_write).init(cursor.*);
                            const state = State(.read_write){ .core = ctx.core, .extra = .{ .moment = &moment } };
                            try net.Remote(repo_kind, repo_opts).addConfig(state, ctx.io, ctx.allocator, ctx.input.name, ctx.input.value, null);
                            try un.write(repo_opts, state, std.Io.Timestamp.now(ctx.io, .real).toSeconds(), .{ .remote = .{ .action = .{ .add = ctx.input } } });
                        }
                    };

                    try self.core.db_file.lock(io, .exclusive);
                    defer self.core.db_file.unlock(io);

                    const history = try DB.ArrayList(.read_write).init(self.core.db.rootCursor());
                    try history.appendContext(
                        .{ .slot = try history.getSlot(-1) },
                        Ctx{ .core = &self.core, .io = io, .allocator = allocator, .input = input },
                    );
                },
            }
        }

        pub fn removeRemote(
            self: *Repo(repo_kind, repo_opts),
            io: std.Io,
            allocator: std.mem.Allocator,
            input: cfg.RemoveConfigInput,
        ) !void {
            switch (repo_kind) {
                .git => {
                    var lock = try fs.LockFile.init(io, self.core.repo_dir, "config");
                    defer lock.deinit(io);

                    try net.Remote(repo_kind, repo_opts).removeConfig(
                        .{ .core = &self.core, .extra = .{ .lock_file_maybe = lock.lock_file } },
                        io,
                        allocator,
                        input.name,
                    );

                    lock.success = true;
                },
                .xit => {
                    const Ctx = struct {
                        core: *Repo(repo_kind, repo_opts).Core,
                        io: std.Io,
                        allocator: std.mem.Allocator,
                        input: cfg.RemoveConfigInput,

                        pub fn run(ctx: @This(), cursor: *DB.Cursor(.read_write)) !void {
                            var moment = try DB.HashMap(.read_write).init(cursor.*);
                            const state = State(.read_write){ .core = ctx.core, .extra = .{ .moment = &moment } };
                            try net.Remote(repo_kind, repo_opts).removeConfig(state, ctx.io, ctx.allocator, ctx.input.name);
                            try un.write(repo_opts, state, std.Io.Timestamp.now(ctx.io, .real).toSeconds(), .{ .remote = .{ .action = .{ .remove = ctx.input } } });
                        }
                    };

                    try self.core.db_file.lock(io, .exclusive);
                    defer self.core.db_file.unlock(io);

                    const history = try DB.ArrayList(.read_write).init(self.core.db.rootCursor());
                    try history.appendContext(
                        .{ .slot = try history.getSlot(-1) },
                        Ctx{ .core = &self.core, .io = io, .allocator = allocator, .input = input },
                    );
                },
            }
        }

        pub fn copyObjects(
            self: *Repo(repo_kind, repo_opts),
            comptime source_repo_kind: RepoKind,
            comptime source_repo_opts: RepoOpts(source_repo_kind),
            obj_iter: *obj.ObjectIterator(source_repo_kind, source_repo_opts),
            io: std.Io,
            progress_ctx_maybe: ?repo_opts.ProgressCtx,
        ) !void {
            switch (repo_kind) {
                .git => {
                    try obj.copyFromObjectIterator(
                        repo_kind,
                        repo_opts,
                        .{ .core = &self.core, .extra = .{} },
                        source_repo_kind,
                        source_repo_opts,
                        obj_iter,
                        io,
                        progress_ctx_maybe,
                    );
                },
                .xit => {
                    const Ctx = struct {
                        core: *Repo(repo_kind, repo_opts).Core,
                        obj_iter: *obj.ObjectIterator(source_repo_kind, source_repo_opts),
                        io: std.Io,
                        progress_ctx_maybe: ?repo_opts.ProgressCtx,

                        pub fn run(ctx: @This(), cursor: *DB.Cursor(.read_write)) !void {
                            var moment = try DB.HashMap(.read_write).init(cursor.*);
                            const state = State(.read_write){ .core = ctx.core, .extra = .{ .moment = &moment } };
                            try obj.copyFromObjectIterator(
                                repo_kind,
                                repo_opts,
                                state,
                                source_repo_kind,
                                source_repo_opts,
                                ctx.obj_iter,
                                ctx.io,
                                ctx.progress_ctx_maybe,
                            );
                            try un.write(repo_opts, state, std.Io.Timestamp.now(ctx.io, .real).toSeconds(), .{ .copy_objects = .{} });
                        }
                    };

                    try self.core.db_file.lock(io, .exclusive);
                    defer self.core.db_file.unlock(io);

                    const history = try DB.ArrayList(.read_write).init(self.core.db.rootCursor());
                    try history.appendContext(
                        .{ .slot = try history.getSlot(-1) },
                        Ctx{ .core = &self.core, .obj_iter = obj_iter, .io = io, .progress_ctx_maybe = progress_ctx_maybe },
                    );
                },
            }
        }

        pub fn clone(
            io: std.Io,
            allocator: std.mem.Allocator,
            url: []const u8,
            cwd_path: []const u8,
            work_path: []const u8,
            global_config_path: ?[]const u8,
            opts: net.CloneOpts(repo_opts.ProgressCtx),
        ) !Repo(repo_kind, repo_opts) {
            return net.clone(repo_kind, repo_opts, io, allocator, url, cwd_path, work_path, global_config_path, opts);
        }

        pub fn fetch(
            self: *Repo(repo_kind, repo_opts),
            io: std.Io,
            allocator: std.mem.Allocator,
            remote_name: []const u8,
            opts: net.Opts(repo_opts.ProgressCtx),
        ) !void {
            switch (repo_kind) {
                .git => {
                    const state = State(.read_write){ .core = &self.core, .extra = .{} };
                    var remote = try net.Remote(repo_kind, repo_opts).open(state.readOnly(), io, allocator, remote_name);
                    defer remote.deinit(io, allocator);
                    try net.fetch(repo_kind, repo_opts, state, io, allocator, &remote, opts);
                },
                .xit => {
                    const Ctx = struct {
                        core: *Repo(repo_kind, repo_opts).Core,
                        io: std.Io,
                        allocator: std.mem.Allocator,
                        remote_name: []const u8,
                        opts: net.Opts(repo_opts.ProgressCtx),

                        pub fn run(ctx: @This(), cursor: *DB.Cursor(.read_write)) !void {
                            var moment = try DB.HashMap(.read_write).init(cursor.*);
                            const state = State(.read_write){ .core = ctx.core, .extra = .{ .moment = &moment } };
                            var remote = try net.Remote(repo_kind, repo_opts).open(state.readOnly(), ctx.io, ctx.allocator, ctx.remote_name);
                            defer remote.deinit(ctx.io, ctx.allocator);
                            try net.fetch(repo_kind, repo_opts, state, ctx.io, ctx.allocator, &remote, ctx.opts);
                            try un.write(repo_opts, state, std.Io.Timestamp.now(ctx.io, .real).toSeconds(), .{ .fetch = .{ .remote_name = ctx.remote_name } });
                        }
                    };

                    try self.core.db_file.lock(io, .exclusive);
                    defer self.core.db_file.unlock(io);

                    const history = try DB.ArrayList(.read_write).init(self.core.db.rootCursor());
                    try history.appendContext(
                        .{ .slot = try history.getSlot(-1) },
                        Ctx{ .core = &self.core, .io = io, .allocator = allocator, .remote_name = remote_name, .opts = opts },
                    );
                },
            }
        }

        pub fn push(
            self: *Repo(repo_kind, repo_opts),
            io: std.Io,
            allocator: std.mem.Allocator,
            remote_name: []const u8,
            refspec_str: []const u8,
            force: bool,
            opts: net.Opts(repo_opts.ProgressCtx),
        ) !void {
            var refspecs: std.ArrayList([]const u8) = .empty;
            defer refspecs.deinit(allocator);
            if (opts.refspecs) |opts_refspecs| {
                try refspecs.appendSlice(allocator, opts_refspecs);
            }

            var refspec = try net_refspec.RefSpec.init(allocator, refspec_str, .push);
            defer refspec.deinit(allocator);

            if (force) {
                refspec.is_force = true;
            }

            const refspec_normalized = try refspec.normalize(allocator);
            defer allocator.free(refspec_normalized);

            try refspecs.append(allocator, refspec_normalized);

            var new_opts = opts;
            new_opts.refspecs = refspecs.items;

            var moment = try self.core.latestMoment();
            const state = State(.read_only){ .core = &self.core, .extra = .{ .moment = &moment } };

            var remote = try net.Remote(repo_kind, repo_opts).open(state, io, allocator, remote_name);
            defer remote.deinit(io, allocator);
            try net.push(repo_kind, repo_opts, state, io, allocator, &remote, new_opts);
        }

        pub fn uploadPack(self: *Repo(repo_kind, repo_opts), io: std.Io, allocator: std.mem.Allocator, reader: *std.Io.Reader, writer: *std.Io.Writer, options: server_upload_pack.Options, progress_ctx_maybe: ?repo_opts.ProgressCtx) !void {
            var moment = try self.core.latestMoment();
            const state = State(.read_only){ .core = &self.core, .extra = .{ .moment = &moment } };
            try server_upload_pack.run(repo_kind, repo_opts, state, io, allocator, reader, writer, options, progress_ctx_maybe);
        }

        pub fn receivePack(self: *Repo(repo_kind, repo_opts), io: std.Io, allocator: std.mem.Allocator, reader: *std.Io.Reader, writer: *std.Io.Writer, options: server_receive_pack.Options, progress_ctx_maybe: ?repo_opts.ProgressCtx) !void {
            switch (repo_kind) {
                .git => {
                    const state = State(.read_write){ .core = &self.core, .extra = .{} };
                    try server_receive_pack.run(repo_kind, repo_opts, state, io, allocator, reader, writer, options, progress_ctx_maybe);
                },
                .xit => {
                    // the refs are advertised before taking the lock, so a client
                    // that is slow to answer doesn't hold up every other writer.
                    // a push made stale in between is refused by its old oids.
                    if (options.advertise_refs or !options.is_stateless) {
                        var moment = try self.core.latestMoment();
                        const state = State(.read_only){ .core = &self.core, .extra = .{ .moment = &moment } };
                        try server_receive_pack.advertise(repo_kind, repo_opts, state, io, allocator, writer, options);
                        if (options.advertise_refs) return;
                        _ = reader.peekByte() catch |err| switch (err) {
                            // a client that hung up has nothing to push
                            error.EndOfStream => return,
                            else => |e| return e,
                        };
                    }

                    const Ctx = struct {
                        core: *Repo(repo_kind, repo_opts).Core,
                        io: std.Io,
                        allocator: std.mem.Allocator,
                        reader: *std.Io.Reader,
                        writer: *std.Io.Writer,
                        options: server_receive_pack.Options,
                        progress_ctx_maybe: ?repo_opts.ProgressCtx,

                        pub fn run(ctx: @This(), cursor: *DB.Cursor(.read_write)) !void {
                            var moment = try DB.HashMap(.read_write).init(cursor.*);
                            const state = State(.read_write){ .core = ctx.core, .extra = .{ .moment = &moment } };

                            // a push that fails gives back what it appended to
                            // the segments. an error from here means the
                            // transaction can't commit, and the lock is still
                            // held, so nothing names those records.
                            const segments = try chunk.listSegments(ctx.io, ctx.allocator, ctx.core.repo_dir);
                            defer ctx.allocator.free(segments);
                            errdefer chunk.truncateSegments(&ctx.core.segment_files, ctx.io, ctx.allocator, ctx.core.repo_dir, segments) catch {};

                            var applied = server_receive_pack.AppliedRefUpdates.init(ctx.allocator);
                            defer applied.deinit();
                            var run_options = ctx.options;
                            // the refs were advertised before the lock
                            run_options.is_stateless = true;
                            const updates = run_options.applied_ref_updates orelse &applied;
                            run_options.applied_ref_updates = updates;
                            try server_receive_pack.run(repo_kind, repo_opts, state, ctx.io, ctx.allocator, ctx.reader, ctx.writer, run_options, ctx.progress_ctx_maybe);
                            // a push that changed no ref leaves no transaction or
                            // undo entry behind
                            if (updates.items.items.len == 0) return error.CancelTransaction;
                            try un.write(repo_opts, state, std.Io.Timestamp.now(ctx.io, .real).toSeconds(), .{ .receive_pack = .{} });
                        }
                    };

                    try self.core.db_file.lock(io, .exclusive);
                    defer self.core.db_file.unlock(io);

                    const history = try DB.ArrayList(.read_write).init(self.core.db.rootCursor());
                    history.appendContext(
                        .{ .slot = try history.getSlot(-1) },
                        Ctx{ .core = &self.core, .io = io, .allocator = allocator, .reader = reader, .writer = writer, .options = options, .progress_ctx_maybe = progress_ctx_maybe },
                    ) catch |err| switch (err) {
                        error.CancelTransaction => {},
                        else => |e| return e,
                    };
                },
            }

            try writer.flush();
        }

        pub fn httpBackend(self: *Repo(repo_kind, repo_opts), io: std.Io, allocator: std.mem.Allocator, reader: *std.Io.Reader, writer: *std.Io.Writer, response_kind: server_http_backend.ResponseKind, options: server_http_backend.Options, progress_ctx_maybe: ?repo_opts.ProgressCtx) !void {
            switch (repo_kind) {
                .git => {
                    const state = State(.read_write){ .core = &self.core, .extra = .{} };
                    server_http_backend.run(repo_kind, repo_opts, state.readOnly(), state, io, allocator, reader, writer, response_kind, options, progress_ctx_maybe) catch |err| switch (err) {
                        error.CancelTransaction => {},
                        else => |e| return e,
                    };
                },
                // only a push's pack writes, so every other request reads the latest moment without locking
                .xit => if (!server_http_backend.needsWriteState(options)) {
                    var moment = try self.core.latestMoment();
                    const state = State(.read_only){ .core = &self.core, .extra = .{ .moment = &moment } };
                    server_http_backend.run(repo_kind, repo_opts, state, null, io, allocator, reader, writer, response_kind, options, progress_ctx_maybe) catch |err| switch (err) {
                        error.CancelTransaction => {},
                        else => |e| return e,
                    };
                } else {
                    const Ctx = struct {
                        core: *Repo(repo_kind, repo_opts).Core,
                        io: std.Io,
                        allocator: std.mem.Allocator,
                        reader: *std.Io.Reader,
                        writer: *std.Io.Writer,
                        response_kind: server_http_backend.ResponseKind,
                        options: server_http_backend.Options,
                        progress_ctx_maybe: ?repo_opts.ProgressCtx,

                        pub fn run(ctx: @This(), cursor: *DB.Cursor(.read_write)) !void {
                            var moment = try DB.HashMap(.read_write).init(cursor.*);
                            const state = State(.read_write){ .core = ctx.core, .extra = .{ .moment = &moment } };

                            // a push that fails gives back what it appended to
                            // the segments, as in `receivePack`
                            const segments = try chunk.listSegments(ctx.io, ctx.allocator, ctx.core.repo_dir);
                            defer ctx.allocator.free(segments);
                            errdefer chunk.truncateSegments(&ctx.core.segment_files, ctx.io, ctx.allocator, ctx.core.repo_dir, segments) catch {};

                            try server_http_backend.run(repo_kind, repo_opts, state.readOnly(), state, ctx.io, ctx.allocator, ctx.reader, ctx.writer, ctx.response_kind, ctx.options, ctx.progress_ctx_maybe);
                            // every request but a push that changed a ref returns
                            // CancelTransaction, so reaching this point means one did
                            try un.write(repo_opts, state, std.Io.Timestamp.now(ctx.io, .real).toSeconds(), .{ .receive_pack = .{} });
                        }
                    };

                    try self.core.db_file.lock(io, .exclusive);
                    defer self.core.db_file.unlock(io);

                    const history = try DB.ArrayList(.read_write).init(self.core.db.rootCursor());
                    history.appendContext(
                        .{ .slot = try history.getSlot(-1) },
                        Ctx{ .core = &self.core, .io = io, .allocator = allocator, .reader = reader, .writer = writer, .response_kind = response_kind, .options = options, .progress_ctx_maybe = progress_ctx_maybe },
                    ) catch |err| switch (err) {
                        error.CancelTransaction => {},
                        else => |e| return e,
                    };
                },
            }

            try writer.flush();
        }

        /// appends the state before history_index, undoing that moment and all later ones.
        pub fn undo(self: *Repo(.xit, repo_opts), io: std.Io, history_index: u64) !void {
            const Ctx = struct {
                core: *Core,
                timestamp: i64,
                action: un.Action(repo_opts.hash),

                pub fn run(ctx: @This(), cursor: *DB.Cursor(.read_write)) !void {
                    var moment = try DB.HashMap(.read_write).init(cursor.*);
                    const state = State(.read_write){ .core = ctx.core, .extra = .{ .moment = &moment } };
                    try un.write(repo_opts, state, ctx.timestamp, ctx.action);
                }
            };

            try self.core.db_file.lock(io, .exclusive);
            defer self.core.db_file.unlock(io);

            const history = try DB.ArrayList(.read_write).init(self.core.db.rootCursor());
            const history_count = try history.count();
            if (history_index == 0 or history_index >= history_count) return error.InvalidHistoryIndex;
            const slot = try history.getSlot(history_index - 1) orelse return error.TransactionNotFound;
            try history.appendContext(.{ .slot = slot }, Ctx{ .core = &self.core, .timestamp = std.Io.Timestamp.now(io, .real).toSeconds(), .action = .{ .undo = .{ .index = history_index, .last_index = history_count - 1 } } });
        }

        /// reclaims objects unreachable from repo state or `options.extra_roots`
        pub fn garbageCollect(
            self: *Repo(.xit, repo_opts),
            io: std.Io,
            allocator: std.mem.Allocator,
            options: gc.GarbageCollectOptions(repo_opts.hash),
            progress_ctx_maybe: ?repo_opts.ProgressCtx,
        ) !gc.GcResult {
            const Ctx = struct {
                core: *Repo(repo_kind, repo_opts).Core,
                io: std.Io,
                allocator: std.mem.Allocator,
                extra_roots: []const [hash.hexLen(repo_opts.hash)]u8,
                progress_ctx_maybe: ?repo_opts.ProgressCtx,
                old_segments: *std.ArrayList(chunk.Segment),

                pub fn run(ctx: @This(), cursor: *DB.Cursor(.read_write)) !void {
                    var moment = try DB.HashMap(.read_write).init(cursor.*);
                    const state = State(.read_write){ .core = ctx.core, .extra = .{ .moment = &moment } };
                    try gc.prune(repo_opts, state, ctx.io, ctx.allocator, ctx.extra_roots, ctx.old_segments, ctx.progress_ctx_maybe);
                    try un.write(repo_opts, state, std.Io.Timestamp.now(ctx.io, .real).toSeconds(), .{ .gc = .{} });
                }
            };

            // unlike the other commands, the lock is still needed after the
            // transaction, so no other process can write while the pruned
            // database is compacted and swapped in
            try self.core.db_file.lock(io, .exclusive);
            defer self.core.db_file.unlock(io);

            const size_before = try self.core.db_file.length(io) + try chunk.segmentsSize(io, allocator, self.core.repo_dir);

            var old_segments: std.ArrayList(chunk.Segment) = .empty;
            defer old_segments.deinit(allocator);
            const history = try DB.ArrayList(.read_write).init(self.core.db.rootCursor());
            try history.appendContext(
                .{ .slot = try history.getSlot(-1) },
                Ctx{ .core = &self.core, .io = io, .allocator = allocator, .extra_roots = options.extra_roots, .progress_ctx_maybe = progress_ctx_maybe, .old_segments = &old_segments },
            );
            const db_size = try gc.compactDatabase(repo_opts, self, io, allocator, progress_ctx_maybe);

            // the old segments are deleted only if no other repo is open (see
            // src/chunk.zig). turning the lock exclusive in place isn't
            // atomic everywhere, so it is given up and tried exclusively.
            var size_waiting: u64 = 0;
            if (old_segments.items.len > 0) if (self.core.reader_lock_file) |file| {
                file.unlock(io);
                // a handle that doesn't hold the lock shared mustn't look like it does
                if (file.tryLock(io, .exclusive) catch false) {
                    const deleted = chunk.deleteSegments(&self.core.segment_files, io, self.core.repo_dir, old_segments.items);
                    file.downgradeLock(io) catch |err| {
                        file.close(io);
                        self.core.reader_lock_file = null;
                        return err;
                    };
                    try deleted;
                } else {
                    file.lock(io, .shared) catch |err| {
                        file.close(io);
                        self.core.reader_lock_file = null;
                        return err;
                    };
                    for (old_segments.items) |segment| size_waiting += segment.size;
                }
            };

            return .{
                .size_before = size_before,
                .size_after = db_size + try chunk.segmentsSize(io, allocator, self.core.repo_dir),
                .size_waiting = size_waiting,
            };
        }
    };
}

/// auto-detects the hash when opening or cloning a repo
pub fn AnyRepo(comptime repo_kind: RepoKind, comptime any_repo_opts: AnyRepoOpts(repo_kind)) type {
    return union(hash.HashKind) {
        sha1: Repo(repo_kind, any_repo_opts.toRepoOptsWithHash(.sha1)),
        sha256: Repo(repo_kind, any_repo_opts.toRepoOptsWithHash(.sha256)),

        pub fn open(io: std.Io, allocator: std.mem.Allocator, init_opts: InitOpts) !AnyRepo(repo_kind, any_repo_opts) {
            const hash_kind: hash.HashKind = if (any_repo_opts.hash) |hash_kind| hash_kind else blk: {
                switch (repo_kind) {
                    .git => {
                        const repo = Repo(.git, any_repo_opts.toRepoOptsWithHash(.sha1)).open(io, allocator, init_opts) catch |err| switch (err) {
                            error.UnexpectedHashKind => break :blk .sha256,
                            else => return err,
                        };
                        return .{ .sha1 = repo };
                    },
                    .xit => {
                        const xitdb = @import("xitdb");

                        const repo_opts = comptime ro_blk: {
                            var ro = any_repo_opts.toRepoOpts();
                            ro.extra.init_db = false;
                            break :ro_blk ro;
                        };
                        var repo = try Repo(repo_kind, repo_opts).open(io, allocator, init_opts);
                        defer repo.deinit(io, allocator);

                        var buffer: [@sizeOf(xitdb.DatabaseHeader)]u8 = @splat(0);
                        var reader = repo.core.db_file.reader(io, &buffer);
                        try reader.seekTo(0);
                        const header = try xitdb.DatabaseHeader.read(&reader.interface);
                        try header.validate();

                        break :blk hash.hashKind(header.hash_id.id, header.hash_size) orelse return error.InvalidHashKind;
                    },
                }
            };
            return switch (hash_kind) {
                inline else => |hk| @unionInit(AnyRepo(repo_kind, any_repo_opts), @tagName(hk), try Repo(repo_kind, any_repo_opts.toRepoOptsWithHash(hk)).open(io, allocator, init_opts)),
            };
        }

        pub fn clone(
            io: std.Io,
            allocator: std.mem.Allocator,
            url: []const u8,
            cwd_path: []const u8,
            work_path: []const u8,
            global_config_path: ?[]const u8,
            opts: net.CloneOpts(any_repo_opts.ProgressCtx),
        ) !AnyRepo(repo_kind, any_repo_opts) {
            if (comptime any_repo_opts.hash) |kind| {
                return @unionInit(@This(), @tagName(kind), try Repo(repo_kind, any_repo_opts.toRepoOptsWithHash(kind)).clone(io, allocator, url, cwd_path, work_path, global_config_path, opts));
            }
            return net.cloneAuto(repo_kind, any_repo_opts, io, allocator, url, cwd_path, work_path, global_config_path, opts);
        }

        pub fn deinit(self: *AnyRepo(repo_kind, any_repo_opts), io: std.Io, allocator: std.mem.Allocator) void {
            switch (self.*) {
                inline else => |*case| case.deinit(io, allocator),
            }
        }
    };
}

/// recognize ordinary git object/ref storage without requiring an existing commit.
pub fn isGitDirectory(io: std.Io, dir: std.Io.Dir) !bool {
    for ([_][]const u8{ "objects", "refs" }) |name| {
        const child = dir.openDir(io, name, .{}) catch |err| switch (err) {
            error.FileNotFound, error.NotDir => return false,
            else => return err,
        };
        child.close(io);
    }
    const head = dir.openFile(io, "HEAD", .{}) catch |err| switch (err) {
        error.FileNotFound => return false,
        else => return err,
    };
    defer head.close(io);
    var buffer: [rf.MAX_REF_CONTENT_SIZE]u8 = undefined;
    if (try head.length(io) > buffer.len) return false;
    var reader = head.reader(io, &.{});
    const len = try reader.interface.readSliceShort(&buffer);
    const value = std.mem.trim(u8, buffer[0..len], " \t\r\n");
    if (std.mem.startsWith(u8, value, "ref:")) {
        const name = std.mem.trim(u8, value[4..], " \t");
        return std.mem.startsWith(u8, name, "refs/") and rf.validateName(name);
    }
    if (value.len != 40 and value.len != 64) return false;
    for (value) |c| if (!std.ascii.isHex(c)) return false;
    return true;
}
