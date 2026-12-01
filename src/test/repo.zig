//! tests that create repos via the Repo struct.
//! runs with both git and xit modes.

const std = @import("std");
const hash = @import("../hash.zig");
const rp = @import("../repo.zig");
const rf = @import("../ref.zig");
const obj = @import("../object.zig");
const mrg = @import("../merge.zig");
const ui = @import("../ui.zig");
const patch = @import("../patch.zig");
const df = @import("../diff.zig");
const tr = @import("../tree.zig");
const idx = @import("../index.zig");

fn addFile(
    comptime repo_kind: rp.RepoKind,
    comptime repo_opts: rp.RepoOpts(repo_kind),
    repo: *rp.Repo(repo_kind, repo_opts),
    io: std.Io,
    allocator: std.mem.Allocator,
    path: []const u8,
    content: []const u8,
) !void {
    if (std.Io.Dir.path.dirname(path)) |parent_path| {
        try repo.core.work_dir.createDirPath(io, parent_path);
    }
    const file = try repo.core.work_dir.createFile(io, path, .{ .truncate = true });
    defer file.close(io);
    try file.writeStreamingAll(io, content);
    try repo.add(io, allocator, &.{path});
}

test "simple" {
    try testSimple(.git, .{ .is_test = true });
    try testSimple(.xit, .{ .is_test = true });
}

fn testSimple(comptime repo_kind: rp.RepoKind, comptime repo_opts: rp.RepoOpts(repo_kind)) !void {
    const io = std.testing.io;
    const allocator = std.testing.allocator;

    // create the temp dir
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const temp_path = try temp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(temp_path);

    const work_path = try std.Io.Dir.path.join(allocator, &.{ temp_path, "repo" });
    defer allocator.free(work_path);

    {
        var repo = try rp.Repo(repo_kind, repo_opts).init(io, allocator, .{ .path = work_path });
        defer repo.deinit(io, allocator);
    }

    var repo = try rp.Repo(repo_kind, repo_opts).open(io, allocator, .{ .path = work_path });
    defer repo.deinit(io, allocator);

    try addFile(repo_kind, repo_opts, &repo, io, allocator, "README.md", "Hello, world!");
    const commit_a = try repo.commit(io, allocator, .{ .message = "a" });
    try addFile(repo_kind, repo_opts, &repo, io, allocator, "README.md", "Goodbye, world!");
    const commit_b = try repo.commit(io, allocator, .{ .message = "b" });
    try repo.remove(io, allocator, &.{"README.md"}, .{});
    const commit_c = try repo.commit(io, allocator, .{ .message = "c" });

    inline for (.{ false, true }) |bare| {
        try repo.addConfig(io, allocator, .{ .name = "core.bare", .value = if (bare) "true" else "false" });
        var root = try ui.rootWidget(repo_kind, repo_opts, &repo, io, allocator, .log);
        defer root.deinit(allocator);

        const tabs = &root.ui_root.box.children.values()[0].widget.ui_root_tabs;
        try std.testing.expectEqual(!bare, tabs.getChildFocusId(.status) != null);
        try std.testing.expectEqual(if (repo_kind == .xit) @as(usize, 4) else 3, tabs.box.children.count() + @intFromBool(bare));

        var config_root = try ui.rootWidget(repo_kind, repo_opts, &repo, io, allocator, .config);
        defer config_root.deinit(allocator);
        try std.testing.expect(config_root.ui_root.box.children.values()[1].widget.stack.getSelected().?.* == .ui_config_list);

        const grid = try root.getGrid().?.toString(allocator);
        defer allocator.free(grid);

        var grid_without_tabs = grid;
        for (0..3) |_| {
            grid_without_tabs = grid_without_tabs[std.mem.findScalar(u8, grid_without_tabs, '\n').? + 1 ..];
        }

        try std.testing.expectEqualStrings(
            \\┌─┐                                     ┌──────────────────────────────────────────────────────────┐
            \\│c│                                     │                                                          │
            \\└─┘                                     │ diff --git a/README.md b/README.md                       │
            \\                                        │ deleted file mode 100644                                 │
            \\ b                                      │ index 6b49ab7..0000000                                   │
            \\                                        │ --- a/README.md                                          │
            \\                                        │ +++ /dev/null                                            │
            \\ a                                      │                                                          │
            \\                                        │                                                          │
            \\                                        │                                                          │
            \\                                        │ @@ -1,1 +0,0 @@                                          │
            \\                                        │ - Goodbye, world!                                        │
            \\                                        │                                                          │
            \\                                        │                                                          │
            \\                                        └──────────────────────────────────────────────────────────┘
        , grid_without_tabs);
    }
    try repo.addConfig(io, allocator, .{ .name = "core.bare", .value = "false" });

    // can't add path that is outside repo
    try std.testing.expectError(error.PathIsOutsideRepo, repo.add(io, allocator, &.{"../README.md"}));

    // commits that haven't changed content are an error
    try std.testing.expectError(error.EmptyCommit, repo.commit(io, allocator, .{ .message = "d" }));

    // put oids in a set
    var oid_set: std.array_hash_map.String(void) = .empty;
    defer oid_set.deinit(allocator);
    try oid_set.put(allocator, &commit_a, {});
    try oid_set.put(allocator, &commit_b, {});
    try oid_set.put(allocator, &commit_c, {});

    // assert that all commits have been found in the log
    {
        var commit_iter = try repo.log(io, allocator, .{});
        defer commit_iter.deinit();
        while (try commit_iter.next(allocator)) |commit_object| {
            defer commit_object.deinit();
            _ = oid_set.swapRemove(&commit_object.oid);
        }
        try std.testing.expectEqual(0, oid_set.count());
    }

    {
        var result = try repo.resetDir(io, allocator, .{ .target = .{ .oid = &commit_b } });
        defer result.deinit();
    }

    {
        const readme_md_content = try repo.core.work_dir.readFileAlloc(io, "README.md", allocator, .limited(1024));
        defer allocator.free(readme_md_content);
        try std.testing.expectEqualStrings("Goodbye, world!", readme_md_content);
    }

    {
        var result = try repo.resetDir(io, allocator, .{ .target = .{ .oid = &commit_a } });
        defer result.deinit();
    }

    {
        const readme_md_content = try repo.core.work_dir.readFileAlloc(io, "README.md", allocator, .limited(1024));
        defer allocator.free(readme_md_content);
        try std.testing.expectEqualStrings("Hello, world!", readme_md_content);
    }

    {
        var result = try repo.resetDir(io, allocator, .{ .target = .{ .oid = &commit_c } });
        defer result.deinit();
    }

    if (repo.core.work_dir.openFile(io, "README.md", .{ .mode = .read_only })) |readme_md| {
        readme_md.close(io);
        return error.FileNotExpected;
    } else |err| switch (err) {
        error.FileNotFound => {},
        else => |e| return e,
    }

    const tag_oid = try repo.addTag(io, allocator, .{ .name = "1.0.0", .message = "hi" });

    // browse directories from commits, trees and annotated tags
    {
        var moment = try repo.core.latestMoment();
        const state = rp.Repo(repo_kind, repo_opts).State(.read_only){ .core = &repo.core, .extra = .{ .moment = &moment } };
        var commit = try obj.Object(repo_kind, repo_opts).initCommit(state, io, allocator, &commit_a);
        defer commit.deinit();
        for ([_][hash.hexLen(repo_opts.hash)]u8{ commit_a, commit.content.commit.tree }) |oid| {
            var dir = try tr.TreeDir(repo_kind, repo_opts).init(state, io, allocator, &oid, "README.md");
            defer dir.deinit();
            try std.testing.expectEqualStrings("README.md", dir.file_name orelse return error.FileNotFound);
            try std.testing.expectEqual(1, dir.entries.count());
        }
        var dir = try tr.TreeDir(repo_kind, repo_opts).init(state, io, allocator, &tag_oid, "");
        defer dir.deinit();
        try std.testing.expectEqual(0, dir.entries.count());
    }

    // coalesce changes without losing either side of a file/directory conflict
    {
        var moment = try repo.core.latestMoment();
        const state = rp.Repo(repo_kind, repo_opts).State(.read_only){ .core = &repo.core, .extra = .{ .moment = &moment } };
        var index = try idx.Index(repo_kind, repo_opts).initFromCommit(state, io, allocator, &commit_a);
        defer index.deinit();
        const entry = (index.entries.get("README.md") orelse return error.EntryNotFound)[0] orelse return error.EntryNotFound;
        const tree_entry = tr.TreeEntry(repo_opts.hash){ .oid = entry.oid, .mode = entry.mode };
        try index.removePath("README.md", null);
        try std.testing.expectEqual(0, index.children.count());
        try index.addTreeEntryFile(&tree_entry, &.{"README.md"}, entry.file_size, 0);
        try std.testing.expectEqual(1, index.changed_paths.count());

        try index.addTreeEntryFile(&tree_entry, &.{ "README.md", "nested", "file" }, entry.file_size, 3);
        try index.addConflictEntries("README.md", .{ null, tree_entry, null });
        try index.removePath("README.md", null);
        try std.testing.expect(index.children.contains("README.md"));
        try index.addConflictEntries("README.md", .{ null, tree_entry, null });
        try index.removeChildren("README.md", null);
        try std.testing.expect(index.entries.contains("README.md"));
        try std.testing.expect(!index.children.contains("README.md"));
        try std.testing.expect((index.children.get("") orelse return error.MissingRoot).contains("README.md"));
        try index.removePath("README.md", null);
        try std.testing.expectEqual(0, index.entries.count());
        try std.testing.expectEqual(0, index.children.count());
        try std.testing.expectEqual(2, index.changed_paths.count());
    }

    // we can enable patches after adding a tag
    if (repo_kind == .xit) {
        try repo.patchAll(io, allocator, null);
    }

    {
        // we can set the tag to HEAD
        var result = try repo.resetDir(io, allocator, .{ .target = .{ .ref = .{ .kind = .tag, .name = "1.0.0" } } });
        defer result.deinit();

        // status works when HEAD points to a tag
        var status = try repo.status(io, allocator);
        defer status.deinit(allocator);
    }
}

test "empty branch" {
    try testEmptyBranch(.git, .{ .is_test = true });
    try testEmptyBranch(.xit, .{ .is_test = true });
}

test "commit stats" {
    try testCommitStats(.{ .is_test = true });
    try testCommitStats(.{ .is_test = true, .hash = .sha256 });
}

fn testCommitStats(comptime opts: rp.RepoOpts(.xit)) !void {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    const DB = rp.Repo(.xit, opts).DB;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const work_path = try temp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(work_path);
    var repo = try rp.Repo(.xit, opts).init(io, allocator, .{ .path = work_path });
    defer repo.deinit(io, allocator);
    try repo.addBranch(io, .{ .name = "empty", .target = .none });
    try std.testing.expectEqual(null, try repo.commitStats(io, allocator, .{ .ref = .{ .kind = .head, .name = "empty" } }));
    try std.testing.expectError(error.RefNotFound, repo.commitStats(io, allocator, .{ .ref = .{ .kind = .head, .name = "missing" } }));
    try std.testing.expectError(error.UnsupportedRefKind, repo.commitStats(io, allocator, .{ .ref = .{ .kind = .none, .name = "HEAD" } }));

    // identical files share edits; only f changes in the cases below.
    try addFile(.xit, opts, &repo, io, allocator, "copy", "a\nb\n");
    try addFile(.xit, opts, &repo, io, allocator, "large", repeat("line\n", 4096));
    try addFile(.xit, opts, &repo, io, allocator, "binary", "\xffbinary");
    const cases = [_]struct { content: ?[]const u8, stats: patch.CommitStats }{
        .{ .content = "a\nb\n", .stats = .{ .first_parent_depth = 1, .lines_added = 4100, .bytes_added = 20495, .files_added = 4 } },
        .{ .content = "a\nB\n", .stats = .{ .lines_changed = 1, .files_changed = 1 } },
        .{ .content = "a\nB\nC\n", .stats = .{ .lines_added = 1, .bytes_added = 2, .files_changed = 1 } },
        .{ .content = "a\n", .stats = .{ .lines_removed = 2, .bytes_removed = 4, .files_changed = 1 } },
        .{ .content = "a\nB\nC\n", .stats = .{ .lines_added = 2, .bytes_added = 4, .files_changed = 1 } },
        // replacements count paired lines once; separate edits aren't paired.
        .{ .content = "x\ny\nz\nw\n", .stats = .{ .lines_added = 1, .lines_changed = 3, .bytes_added = 2, .files_changed = 1 } },
        .{ .content = "p\nq\n", .stats = .{ .lines_changed = 2, .lines_removed = 2, .bytes_removed = 4, .files_changed = 1 } },
        .{ .content = "q\nr\n", .stats = .{ .lines_added = 1, .lines_removed = 1, .files_changed = 1 } },
        .{ .content = "", .stats = .{ .lines_removed = 2, .bytes_removed = 4, .files_changed = 1 } },
        // empty files, real blank lines, and changes to the final newline.
        .{ .content = "\n", .stats = .{ .lines_added = 1, .bytes_added = 1, .files_changed = 1 } },
        .{ .content = "", .stats = .{ .lines_removed = 1, .bytes_removed = 1, .files_changed = 1 } },
        .{ .content = null, .stats = .{ .files_removed = 1 } },
        .{ .content = "", .stats = .{ .files_added = 1 } },
        .{ .content = "a", .stats = .{ .lines_added = 1, .bytes_added = 1, .files_changed = 1 } },
        .{ .content = "a\n", .stats = .{ .lines_changed = 1, .bytes_added = 1, .files_changed = 1 } },
        .{ .content = "a", .stats = .{ .lines_changed = 1, .bytes_removed = 1, .files_changed = 1 } },
        // binary transitions have zero line totals even when retained text changes.
        .{ .content = "\xffbinary", .stats = .{ .bytes_added = 6, .files_changed = 1 } },
        .{ .content = "changed\n", .stats = .{ .bytes_added = 1, .files_changed = 1 } },
        .{ .content = "\xfebinary", .stats = .{ .bytes_removed = 1, .files_changed = 1 } },
        .{ .content = "\xfebinary\n", .stats = .{ .bytes_added = 1, .files_changed = 1 } },
        .{ .content = null, .stats = .{ .bytes_removed = 8, .files_removed = 1 } },
        .{ .content = "hello\n", .stats = .{ .lines_added = 1, .bytes_added = 6, .files_added = 1 } },
    };
    var root_oid: [hash.hexLen(opts.hash)]u8 = undefined;
    var last_oid: [hash.hexLen(opts.hash)]u8 = undefined;
    for (cases, 0..) |case, i| {
        errdefer std.debug.print("commit stats: {s}, case {d}\n", .{ @tagName(opts.hash), i });
        if (case.content) |content| {
            try addFile(.xit, opts, &repo, io, allocator, "f", content);
        } else {
            try repo.remove(io, allocator, &.{"f"}, .{});
        }
        last_oid = try repo.commit(io, allocator, .{ .message = "edit", .timestamp = i });
        if (i == 0) root_oid = last_oid;
        // indexed queries need no allocations, even for the large root commit.
        var failing = std.testing.FailingAllocator.init(allocator, .{ .fail_index = 0 });
        try std.testing.expectEqual(null, try repo.commitStats(io, allocator, .{ .oid = &last_oid }));
        try repo.patchAll(io, allocator, null);
        var expected = case.stats;
        expected.first_parent_depth = i + 1;
        try std.testing.expectEqualDeep(expected, (try repo.commitStats(io, failing.allocator(), .{ .oid = &last_oid })).?);
    }

    last_oid = try repo.commit(io, allocator, .{ .message = "empty", .allow_empty = true });
    try repo.patchAll(io, allocator, null);
    try std.testing.expectEqualDeep(patch.CommitStats{ .first_parent_depth = cases.len + 1 }, (try repo.commitStats(io, allocator, .{ .oid = &last_oid })).?);

    // use the first parent of a merge, retaining growth and shrinkage separately.
    try addFile(.xit, opts, &repo, io, allocator, "copy", "a\n");
    const merge_oid = try repo.commit(io, allocator, .{ .message = "merge", .parent_oids = &.{ root_oid, last_oid } });
    try repo.patchAll(io, allocator, null);
    const expected = patch.CommitStats{ .first_parent_depth = 2, .lines_changed = 1, .lines_removed = 2, .bytes_added = 2, .bytes_removed = 2, .files_changed = 2 };
    const tag_oid = try repo.addTag(io, allocator, .{ .name = "stats", .message = "stats" });
    for ([_]rf.RefOrOid(opts.hash){ .{ .oid = &merge_oid }, .{ .ref = .{ .kind = .head, .name = "master" } }, .{ .ref = .{ .kind = .tag, .name = "stats" } }, .{ .oid = &tag_oid } }) |target| {
        try std.testing.expectEqualDeep(expected, (try repo.commitStats(io, allocator, target)).?);
    }
    try std.testing.expectEqualDeep(cases[0].stats, (try repo.commitStats(io, allocator, .{ .oid = &root_oid })).?);

    // a malformed summary is an error.
    const Ctx = struct {
        oid: [hash.hexLen(opts.hash)]u8,
        pub fn run(ctx: @This(), cursor: *DB.Cursor(.read_write)) !void {
            const moment = try DB.HashMap(.read_write).init(cursor.*);
            const summaries = try DB.CountedHashMap(.read_write).init(try moment.putCursor(hash.hashInt(opts.hash, patch.COMMIT_ID_TO_STATS_KEY)));
            try summaries.put(try hash.hexToInt(opts.hash, &ctx.oid), .{ .bytes = &.{0} });
        }
    };
    const history = try DB.ArrayList(.read_write).init(repo.core.db.rootCursor());
    try history.appendContext(.{ .slot = try history.getSlot(-1) }, Ctx{ .oid = merge_oid });
    try std.testing.expectError(error.InvalidCommitStats, repo.commitStats(io, allocator, .{ .oid = &merge_oid }));
}

fn testEmptyBranch(comptime repo_kind: rp.RepoKind, comptime repo_opts: rp.RepoOpts(repo_kind)) !void {
    const io = std.testing.io;
    const allocator = std.testing.allocator;

    // create the temp dir
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const temp_path = try temp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(temp_path);

    const work_path = try std.Io.Dir.path.join(allocator, &.{ temp_path, "repo" });
    defer allocator.free(work_path);

    {
        var repo = try rp.Repo(repo_kind, repo_opts).init(io, allocator, .{ .path = work_path });
        defer repo.deinit(io, allocator);
    }

    var repo = try rp.Repo(repo_kind, repo_opts).open(io, allocator, .{ .path = work_path });
    defer repo.deinit(io, allocator);

    try addFile(repo_kind, repo_opts, &repo, io, allocator, "README.md", "Hello, world!");
    _ = try repo.commit(io, allocator, .{ .message = "a" });
    try addFile(repo_kind, repo_opts, &repo, io, allocator, "README.md", "Goodbye, world!");
    const commit_b = try repo.commit(io, allocator, .{ .message = "b" });

    // create empty branch with no target, so it doesn't point to anything
    try repo.addBranch(io, .{ .name = "foo", .target = .none });
    if (repo_kind == .xit) {
        try std.testing.expectEqual(null, try repo.commitStats(io, allocator, .{ .ref = .{ .kind = .head, .name = "foo" } }));
    }

    // make an empty commit at foo without checking it out
    const commit_c = try repo.commitAtRef(io, allocator, .{ .message = "c" }, null, .{ .kind = .head, .name = "foo" });

    // foo points to c
    {
        const oid_foo = try repo.readRef(io, .{ .kind = .head, .name = "foo" }) orelse return error.RefNotFound;
        try std.testing.expectEqualStrings(&commit_c, &oid_foo);
    }

    // master points to b
    const oid_master = try repo.readRef(io, .{ .kind = .head, .name = "master" }) orelse return error.RefNotFound;
    try std.testing.expectEqualStrings(&commit_b, &oid_master);

    // c has no parents
    {
        var obj_iter = try repo.log(io, allocator, .{ .start_oids = &.{commit_c} });
        defer obj_iter.deinit();
        var count: usize = 0;
        while (try obj_iter.next(allocator)) |commit| {
            defer commit.deinit();
            count += 1;
        }
        try std.testing.expectEqual(1, count);
    }

    // make another empty commit at foo without checking it out
    const commit_d = try repo.commitAtRef(io, allocator, .{ .message = "d" }, null, .{ .kind = .head, .name = "foo" });
    if (repo_kind == .xit) {
        try repo.patchAll(io, allocator, null);
        try std.testing.expectEqual(1, (try repo.commitStats(io, allocator, .{ .oid = &commit_c })).?.first_parent_depth);
        try std.testing.expectEqual(2, (try repo.commitStats(io, allocator, .{ .oid = &commit_d })).?.first_parent_depth);
    }

    // foo points to d
    {
        const oid_foo = try repo.readRef(io, .{ .kind = .head, .name = "foo" }) orelse return error.RefNotFound;
        try std.testing.expectEqualStrings(&commit_d, &oid_foo);
    }
}

test "merge" {
    try testMerge(.git, .{ .is_test = true });
    try testMerge(.xit, .{ .is_test = true });
}

test "merge ancestry" {
    try testMergeAncestry(.git, .{ .is_test = true }, .basic);
    try testMergeAncestry(.git, .{ .is_test = true }, .equal_timestamps);
    try testMergeAncestry(.git, .{ .is_test = true }, .clock_skew);
    try testMergeAncestry(.git, .{ .is_test = true }, .criss_cross);
    try testMergeAncestry(.git, .{ .is_test = true }, .diamonds);
    try testMergeAncestry(.git, .{ .is_test = true }, .tags);

    try testMergeAncestry(.xit, .{ .is_test = true }, .basic);
    try testMergeAncestry(.xit, .{ .is_test = true }, .equal_timestamps);
    try testMergeAncestry(.xit, .{ .is_test = true }, .clock_skew);
    try testMergeAncestry(.xit, .{ .is_test = true }, .criss_cross);
    try testMergeAncestry(.xit, .{ .is_test = true }, .diamonds);
    try testMergeAncestry(.xit, .{ .is_test = true }, .tags);
}

fn testMergeAncestry(
    comptime repo_kind: rp.RepoKind,
    comptime repo_opts: rp.RepoOpts(repo_kind),
    comptime case: enum { basic, equal_timestamps, clock_skew, criss_cross, diamonds, tags },
) !void {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    errdefer std.debug.print("merge ancestry: {s}, {s}\n", .{ @tagName(repo_kind), @tagName(case) });

    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const temp_path = try temp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(temp_path);
    const work_path = try std.Io.Dir.path.join(allocator, &.{ temp_path, "repo" });
    defer allocator.free(work_path);
    var repo = try rp.Repo(repo_kind, repo_opts).init(io, allocator, .{ .path = work_path });
    defer repo.deinit(io, allocator);

    const parents: []const []const usize = switch (case) {
        .basic => &.{ &.{}, &.{0}, &.{0}, &.{ 1, 2 }, &.{3}, &.{} },
        // a--b--c, with d's parents [b, c], so c is the base of c and d
        .equal_timestamps => &.{ &.{}, &.{0}, &.{1}, &.{ 1, 2 } },
        // d merges b and c, and both tips descend from d despite their dates
        .clock_skew => &.{ &.{}, &.{0}, &.{0}, &.{ 2, 1 }, &.{ 3, 2 }, &.{ 1, 4 }, &.{ 3, 2 } },
        // b and c are incomparable best bases of the two merge commits
        .criss_cross => &.{ &.{}, &.{0}, &.{0}, &.{ 1, 2 }, &.{ 2, 1 } },
        // many paths through a small graph must not cause repeated reads
        .diamonds => &.{
            &.{},         &.{0},        &.{0},        &.{ 1, 2 },   &.{ 1, 2 },
            &.{ 3, 4 },   &.{ 3, 4 },   &.{ 5, 6 },   &.{ 5, 6 },   &.{ 7, 8 },
            &.{ 7, 8 },   &.{ 9, 10 },  &.{ 9, 10 },  &.{ 11, 12 }, &.{ 11, 12 },
            &.{ 13, 14 }, &.{ 13, 14 }, &.{ 15, 16 }, &.{ 15, 16 }, &.{ 17, 18 },
            &.{ 17, 18 }, &.{ 19, 20 }, &.{ 19, 20 }, &.{ 21, 22 }, &.{ 21, 22 },
            &.{},
        },
        .tags => &.{ &.{}, &.{0} },
    };
    const oid_count = parents.len + (if (case == .tags) 2 else 0);
    var oids: [oid_count][hash.hexLen(repo_opts.hash)]u8 = undefined;
    for (parents, 0..) |parent_indices, i| {
        var parent_oids: [2][hash.hexLen(repo_opts.hash)]u8 = undefined;
        for (parent_indices, 0..) |parent, j| parent_oids[j] = oids[parent];
        const message = [_]u8{'a' + @as(u8, @intCast(i))};
        if (case == .tags) try addFile(repo_kind, repo_opts, &repo, io, allocator, "f.txt", &message);
        oids[i] = try repo.commit(io, allocator, .{
            .message = &message,
            .parent_oids = parent_oids[0..parent_indices.len],
            .allow_empty = true,
            .timestamp = switch (case) {
                .equal_timestamps => 100,
                .clock_skew => ([_]u64{ 161, 137, 173, 146, 117, 166, 120 })[i],
                else => 100 + i,
            },
        });
    }
    if (case == .tags) {
        oids[2] = try repo.addTag(io, allocator, .{ .name = "tag", .message = "annotated" });
        try repo.resetAdd(io, .{ .oid = &oids[2] });
        oids[3] = try repo.addTag(io, allocator, .{ .name = "nested", .message = "annotated" });
        try repo.resetAdd(io, .{ .oid = &oids[1] });
    }

    var moment = try repo.core.latestMoment();
    const state = rp.Repo(repo_kind, repo_opts).State(.read_only){ .core = &repo.core, .extra = .{ .moment = &moment } };
    // count open object readers through Io
    var files = struct {
        threaded: std.Io.Threaded,
        open_count: usize = 0,
        read_count: usize = 0,

        fn open(userdata: ?*anyopaque, dir: std.Io.Dir, path: []const u8, opts: std.Io.Dir.OpenFileOptions) std.Io.File.OpenError!std.Io.File {
            const file = try std.testing.io.vtable.dirOpenFile(userdata, dir, path, opts);
            const threaded: *std.Io.Threaded = @ptrCast(@alignCast(userdata.?));
            const self: *@This() = @fieldParentPtr("threaded", threaded);
            self.open_count += 1;
            self.read_count += 1;
            return file;
        }

        fn close(userdata: ?*anyopaque, handles: []const std.Io.File) void {
            const threaded: *std.Io.Threaded = @ptrCast(@alignCast(userdata.?));
            const self: *@This() = @fieldParentPtr("threaded", threaded);
            self.open_count -= handles.len;
            std.testing.io.vtable.fileClose(userdata, handles);
        }
    }{ .threaded = std.Io.Threaded.init(allocator, .{}) };
    defer files.threaded.deinit();
    var vtable = std.testing.io.vtable.*;
    vtable.dirOpenFile = @TypeOf(files).open;
    vtable.fileClose = @TypeOf(files).close;
    const ancestry_io: std.Io = .{ .userdata = &files.threaded, .vtable = &vtable };

    const Query = struct { a: usize, b: usize, ancestor: anyerror!usize, descendent: ?usize, max_reads: usize = oid_count };
    const queries: []const Query = switch (case) {
        .basic => &.{
            .{ .a = 0, .b = 0, .ancestor = 0, .descendent = 0, .max_reads = 1 },
            .{ .a = 0, .b = 4, .ancestor = 0, .descendent = 4 },
            .{ .a = 3, .b = 4, .ancestor = 3, .descendent = 4 },
            .{ .a = 1, .b = 2, .ancestor = 0, .descendent = null },
            .{ .a = 2, .b = 4, .ancestor = 2, .descendent = 4 },
            .{ .a = 4, .b = 5, .ancestor = error.NoCommonAncestor, .descendent = null },
        },
        .equal_timestamps => &.{.{ .a = 2, .b = 3, .ancestor = 2, .descendent = 3 }},
        .clock_skew => &.{.{ .a = 5, .b = 6, .ancestor = 3, .descendent = null }},
        .criss_cross => &.{.{ .a = 3, .b = 4, .ancestor = error.MultipleMergeBases, .descendent = null }},
        .diamonds => &.{
            .{ .a = 21, .b = 23, .ancestor = 21, .descendent = 23, .max_reads = 3 },
            .{ .a = 0, .b = 23, .ancestor = 0, .descendent = 23 },
            .{ .a = 23, .b = 24, .ancestor = error.MultipleMergeBases, .descendent = null },
            .{ .a = 23, .b = 25, .ancestor = error.NoCommonAncestor, .descendent = null },
        },
        .tags => &.{
            .{ .a = 0, .b = 2, .ancestor = 0, .descendent = 1 },
            .{ .a = 1, .b = 2, .ancestor = 1, .descendent = 1, .max_reads = 2 },
            .{ .a = 2, .b = 2, .ancestor = 1, .descendent = 1, .max_reads = 2 },
            .{ .a = 2, .b = 3, .ancestor = 1, .descendent = 1, .max_reads = 3 },
            .{ .a = 3, .b = 3, .ancestor = 1, .descendent = 1, .max_reads = 3 },
        },
    };
    for (queries) |query| {
        for ([_][2]usize{ .{ query.a, query.b }, .{ query.b, query.a } }) |pair| {
            errdefer std.debug.print("commits: {d}, {d}\n", .{ pair[0], pair[1] });
            files.read_count = 0;
            const descendent = mrg.getDescendent(repo_kind, repo_opts, state, ancestry_io, allocator, &oids[pair[0]], &oids[pair[1]]);
            try std.testing.expectEqual(0, files.open_count);
            try std.testing.expect(files.read_count <= query.max_reads);
            if (query.descendent) |expected| {
                try std.testing.expectEqualStrings(&oids[expected], &(try descendent));
            } else {
                try std.testing.expectError(error.DescendentNotFound, descendent);
            }
            files.read_count = 0;
            const ancestor = mrg.commonAncestor(repo_kind, repo_opts, state, ancestry_io, allocator, &oids[pair[0]], &oids[pair[1]]);
            try std.testing.expectEqual(0, files.open_count);
            try std.testing.expect(files.read_count <= query.max_reads);
            if (query.ancestor) |expected| {
                try std.testing.expectEqualStrings(&oids[expected], &(try ancestor));
            } else |err| {
                try std.testing.expectError(err, ancestor);
            }
        }
    }
    if (case == .criss_cross) {
        try repo.core.work_dir.writeFile(io, .{ .sub_path = "local.txt", .data = "local" });
        try std.testing.expectError(error.MultipleMergeBases, repo.merge(io, allocator, .{ .kind = .full, .action = .{ .new = .{ .source = &.{.{ .oid = &oids[3] }} } } }, null));
        try std.testing.expectEqual(oids[4], (try repo.readRef(io, .{ .kind = .none, .name = "HEAD" })).?);
        try std.testing.expectEqual(null, try repo.readRef(io, .{ .kind = .none, .name = "MERGE_HEAD" }));
        var status = try repo.status(io, allocator);
        defer status.deinit(allocator);
        try std.testing.expectEqual(0, status.index.entries.count());
        const content = try repo.core.work_dir.readFileAlloc(io, "local.txt", allocator, .limited(1024));
        defer allocator.free(content);
        try std.testing.expectEqualStrings("local", content);
    }
    if (case == .tags) {
        var reset = try repo.resetDir(io, allocator, .{ .target = .{ .oid = &oids[0] } });
        defer reset.deinit();
        try repo.addBranch(io, .{ .name = "target" });
        var at_ref = try repo.mergeAtRef(io, allocator, .{ .kind = .full, .action = .{ .new = .{ .source = &.{.{ .oid = &oids[2] }} } } }, .{ .kind = .head, .name = "target" }, null);
        defer at_ref.deinit();
        try std.testing.expect(at_ref.result == .fast_forward);
        try std.testing.expectEqual(oids[1], (try repo.readRef(io, .{ .kind = .head, .name = "target" })).?);
        var merge = try repo.merge(io, allocator, .{ .kind = .full, .action = .{ .new = .{ .source = &.{.{ .oid = &oids[3] }} } } }, null);
        defer merge.deinit();
        try std.testing.expect(merge.result == .fast_forward);
        try std.testing.expectEqual(oids[1], (try repo.readRef(io, .{ .kind = .none, .name = "HEAD" })).?);
        const content = try repo.core.work_dir.readFileAlloc(io, "f.txt", allocator, .limited(1024));
        defer allocator.free(content);
        try std.testing.expectEqualStrings("b", content);
    }
}

test "merge local changes" {
    try testMergeLocalChanges(.git, .{ .is_test = true }, .unstaged);
    try testMergeLocalChanges(.git, .{ .is_test = true }, .staged);
    try testMergeLocalChanges(.git, .{ .is_test = true }, .untracked);
    try testMergeLocalChanges(.git, .{ .is_test = true }, .deleted);
    try testMergeLocalChanges(.git, .{ .is_test = true }, .unrelated);
    try testMergeLocalChanges(.git, .{ .is_test = true }, .unrelated_staged);
    try testMergeLocalChanges(.git, .{ .is_test = true }, .unborn);
    try testMergeLocalChanges(.git, .{ .is_test = true }, .unborn_clean);
    try testMergeLocalChanges(.git, .{ .is_test = true }, .backup);
    try testMergeLocalChanges(.git, .{ .is_test = true }, .backup_incoming);
    try testMergeLocalChanges(.git, .{ .is_test = true }, .backup_directory);

    try testMergeLocalChanges(.xit, .{ .is_test = true }, .unstaged);
    try testMergeLocalChanges(.xit, .{ .is_test = true }, .staged);
    try testMergeLocalChanges(.xit, .{ .is_test = true }, .untracked);
    try testMergeLocalChanges(.xit, .{ .is_test = true }, .deleted);
    try testMergeLocalChanges(.xit, .{ .is_test = true }, .unrelated);
    try testMergeLocalChanges(.xit, .{ .is_test = true }, .unrelated_staged);
    try testMergeLocalChanges(.xit, .{ .is_test = true }, .unborn);
    try testMergeLocalChanges(.xit, .{ .is_test = true }, .unborn_clean);
    try testMergeLocalChanges(.xit, .{ .is_test = true }, .backup);
    try testMergeLocalChanges(.xit, .{ .is_test = true }, .backup_incoming);
    try testMergeLocalChanges(.xit, .{ .is_test = true }, .backup_directory);
}

fn testMergeLocalChanges(
    comptime repo_kind: rp.RepoKind,
    comptime repo_opts: rp.RepoOpts(repo_kind),
    case: enum { unstaged, staged, untracked, deleted, unrelated, unrelated_staged, unborn, unborn_clean, backup, backup_incoming, backup_directory },
) !void {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    errdefer std.debug.print("merge local changes: {s}, {s}\n", .{ @tagName(repo_kind), @tagName(case) });
    const incoming_backup = case == .backup_incoming or case == .backup_directory;
    const backup = case == .backup or incoming_backup;

    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const temp_path = try temp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(temp_path);
    const work_path = try std.Io.Dir.path.join(allocator, &.{ temp_path, "repo" });
    defer allocator.free(work_path);
    var repo = try rp.Repo(repo_kind, repo_opts).init(io, allocator, .{ .path = work_path });
    defer repo.deinit(io, allocator);

    var target_oid: ?[hash.hexLen(repo_opts.hash)]u8 = null;
    const source_oid = if (case == .unborn or case == .unborn_clean) blk: {
        // create the source without giving HEAD a commit or leaving staged files
        try addFile(repo_kind, repo_opts, &repo, io, allocator, "f.txt", "source");
        var status = try repo.status(io, allocator);
        defer status.deinit(allocator);
        const entry = status.index.entries.get("f.txt").?[0].?;
        var tree = try obj.Tree.init(allocator);
        defer tree.deinit();
        try tree.addBlobEntry(entry.mode, "f.txt", &entry.oid);
        const oid = try repo.commitAtRef(io, allocator, .{ .message = "source", .timestamp = 1 }, &tree, .{ .kind = .head, .name = "source" });
        try repo.remove(io, allocator, &.{"f.txt"}, .{ .force = true });
        break :blk oid;
    } else blk: {
        if (case != .untracked and !backup) try addFile(repo_kind, repo_opts, &repo, io, allocator, "f.txt", "base");
        if (case == .unrelated or case == .unrelated_staged) try addFile(repo_kind, repo_opts, &repo, io, allocator, "other.txt", "base");
        const base_oid = try repo.commit(io, allocator, .{ .message = "base", .allow_empty = true, .timestamp = 1 });
        try addFile(repo_kind, repo_opts, &repo, io, allocator, if (backup) "f.txt/child" else "f.txt", "source");
        if (incoming_backup) try addFile(repo_kind, repo_opts, &repo, io, allocator, if (case == .backup_incoming) "f.txt~master" else "f.txt~master/child", "incoming");
        const oid = try repo.commit(io, allocator, .{ .message = "source", .timestamp = 2 });
        var result = try repo.resetDir(io, allocator, .{ .target = .{ .oid = &base_oid } });
        defer result.deinit();
        target_oid = base_oid;
        if (backup) {
            try addFile(repo_kind, repo_opts, &repo, io, allocator, "f.txt", "target");
            target_oid = try repo.commit(io, allocator, .{ .message = "target", .timestamp = 3 });
        }
        break :blk oid;
    };
    const local_path = switch (case) {
        .unrelated, .unrelated_staged, .unborn_clean, .backup_incoming, .backup_directory => "other.txt",
        .backup => "f.txt~master",
        else => "f.txt",
    };
    if (case == .deleted) {
        try repo.core.work_dir.deleteFile(io, local_path);
    } else {
        try repo.core.work_dir.writeFile(io, .{ .sub_path = local_path, .data = "local" });
    }
    if (case == .staged or case == .unrelated_staged) try repo.add(io, allocator, &.{local_path});
    var before = try repo.status(io, allocator);
    defer before.deinit(allocator);

    const allowed = case == .unrelated or case == .unborn_clean;
    var result_or_err = repo.merge(io, allocator, .{ .kind = .full, .action = .{ .new = .{ .algo = .diff3, .source = &.{.{ .oid = &source_oid }} } } }, null);
    if (result_or_err) |*result| {
        defer result.deinit();
        try std.testing.expect(allowed);
        try std.testing.expect(result.result == .fast_forward);
    } else |err| {
        if (allowed) return err;
        try std.testing.expectEqual(if (incoming_backup) error.MergeBackupPathConflict else error.CannotMergeWithLocalChanges, err);
    }

    var after = try repo.status(io, allocator);
    defer after.deinit(allocator);
    if (case == .deleted) {
        try std.testing.expect(after.work_dir_deleted.contains(local_path));
    } else {
        const content = try repo.core.work_dir.readFileAlloc(io, local_path, allocator, .limited(1024));
        defer allocator.free(content);
        try std.testing.expectEqualStrings("local", content);
    }
    try std.testing.expectEqual(if (allowed) source_oid else target_oid, try repo.readRef(io, .{ .kind = .none, .name = "HEAD" }));
    if (allowed) {
        try std.testing.expectEqual(0, after.index_added.count() + after.index_modified.count() + after.index_deleted.count());
        const content = try repo.core.work_dir.readFileAlloc(io, "f.txt", allocator, .limited(1024));
        defer allocator.free(content);
        try std.testing.expectEqualStrings("source", content);
    } else {
        try std.testing.expectEqualDeep(before.index.entries.get("f.txt"), after.index.entries.get("f.txt"));
        try std.testing.expectEqualDeep(before.index.entries.get(local_path), after.index.entries.get(local_path));
    }
    try std.testing.expectEqual(null, try repo.readRef(io, .{ .kind = .none, .name = "MERGE_HEAD" }));
}

test "merge abort" {
    try testMergeAbort(.git, .{ .is_test = true }, .file_dir);
    try testMergeAbort(.git, .{ .is_test = true }, .dir_file);
    try testMergeAbort(.xit, .{ .is_test = true }, .file_dir);
    try testMergeAbort(.xit, .{ .is_test = true }, .dir_file);
}

fn testMergeAbort(comptime repo_kind: rp.RepoKind, comptime repo_opts: rp.RepoOpts(repo_kind), case: enum { file_dir, dir_file }) !void {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    errdefer std.debug.print("merge abort: {s}, {s}\n", .{ @tagName(repo_kind), @tagName(case) });

    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const temp_path = try temp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(temp_path);
    const work_path = try std.Io.Dir.path.join(allocator, &.{ temp_path, "repo" });
    defer allocator.free(work_path);
    var repo = try rp.Repo(repo_kind, repo_opts).init(io, allocator, .{ .path = work_path });
    defer repo.deinit(io, allocator);

    const target_path = if (case == .file_dir) "f.txt" else "f.txt/dir/g.txt";
    const source_path = if (case == .file_dir) "f.txt/dir/g.txt" else "f.txt";
    try addFile(repo_kind, repo_opts, &repo, io, allocator, "local.txt", "base");
    const base_oid = try repo.commit(io, allocator, .{ .message = "base", .timestamp = 1 });
    try addFile(repo_kind, repo_opts, &repo, io, allocator, source_path, "source");
    try addFile(repo_kind, repo_opts, &repo, io, allocator, "added.txt", "source");
    const source_oid = try repo.commit(io, allocator, .{ .message = "source", .timestamp = 2 });
    {
        var result = try repo.resetDir(io, allocator, .{ .target = .{ .oid = &base_oid } });
        defer result.deinit();
    }
    try addFile(repo_kind, repo_opts, &repo, io, allocator, target_path, "target");
    const target_oid = try repo.commit(io, allocator, .{ .message = "target", .timestamp = 3 });
    try repo.core.work_dir.writeFile(io, .{ .sub_path = "local.txt", .data = "local" });
    if (case == .dir_file) try repo.core.work_dir.writeFile(io, .{ .sub_path = "f.txt/local.txt", .data = "untracked" });
    {
        var merge = try repo.merge(io, allocator, .{ .kind = .full, .action = .{ .new = .{ .source = &.{.{ .oid = &source_oid }} } } }, null);
        defer merge.deinit();
        try std.testing.expect(merge.result == .conflict);
    }
    {
        var result = try repo.resetDir(io, allocator, .{ .target = null, .force = true });
        defer result.deinit();
    }
    var status = try repo.status(io, allocator);
    defer status.deinit(allocator);
    try std.testing.expectEqual(0, status.unresolved_conflicts.count() + status.index_added.count() + status.index_modified.count() + status.index_deleted.count() + status.work_dir_deleted.count());
    try std.testing.expectEqual(1, status.work_dir_modified.count());
    for ([_][]const u8{ target_path, "local.txt" }, [_][]const u8{ "target", "local" }) |path, expected| {
        const content = try repo.core.work_dir.readFileAlloc(io, path, allocator, .limited(1024));
        defer allocator.free(content);
        try std.testing.expectEqualStrings(expected, content);
    }
    try std.testing.expect(!status.untracked.contains("added.txt"));
    if (case == .dir_file) try std.testing.expect(status.untracked.contains("f.txt/local.txt"));
    try std.testing.expectEqual(target_oid, (try repo.readRef(io, .{ .kind = .none, .name = "HEAD" })).?);
    try std.testing.expectEqual(null, try repo.readRef(io, .{ .kind = .none, .name = "MERGE_HEAD" }));
}

test "merge conflict mode" {
    try testMergeConflictMode(.git, .{ .is_test = true }, .diff3);
    try testMergeConflictMode(.xit, .{ .is_test = true }, .diff3);
    try testMergeConflictMode(.xit, .{ .is_test = true }, .patch);
}

fn testMergeConflictMode(comptime repo_kind: rp.RepoKind, comptime repo_opts: rp.RepoOpts(repo_kind), algo: mrg.MergeAlgorithm) !void {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    errdefer std.debug.print("mode merge: {s}, {s}\n", .{ @tagName(repo_kind), @tagName(algo) });

    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const temp_path = try temp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(temp_path);
    const work_path = try std.Io.Dir.path.join(allocator, &.{ temp_path, "repo" });
    defer allocator.free(work_path);
    var repo = try rp.Repo(repo_kind, repo_opts).init(io, allocator, .{ .path = work_path });
    defer repo.deinit(io, allocator);

    // text edits merge cleanly, but changing a regular file to a symlink
    // on one side and making it executable on the other is a mode conflict
    // build trees directly so this also works without filesystem symlinks
    const names = [_][]const u8{ "base", "target", "source" };
    const modes = [_]u32{ 0o100644, 0o120000, 0o100755 };
    var oids: [3][hash.hexLen(repo_opts.hash)]u8 = undefined;
    for ([_][]const u8{ "a\nb\nc\nd\ne", "A\nb\nc\nd\ne", "a\nb\nc\nd\nE" }, 0..) |content, i| {
        try addFile(repo_kind, repo_opts, &repo, io, allocator, "f.txt", content);
        var status = try repo.status(io, allocator);
        defer status.deinit(allocator);
        var tree = try obj.Tree.init(allocator);
        defer tree.deinit();
        try tree.addBlobEntry(@bitCast(modes[i]), "f.txt", &status.index.entries.get("f.txt").?[0].?.oid);
        oids[i] = try repo.commitAtRef(io, allocator, .{
            .message = names[i],
            .parent_oids = if (i == 0) &.{} else &.{oids[0]},
            .timestamp = i + 1,
        }, &tree, .{ .kind = .head, .name = names[i] });
        if (repo_kind == .xit and i == 0) {
            // a mode-only commit inherits the file's patch state, recording only its commit.
            try tree.addBlobEntry(@bitCast(@as(u32, 0o100755)), "f.txt", &status.index.entries.get("f.txt").?[0].?.oid);
            const mode_oid = try repo.commitAtRef(io, allocator, .{ .message = "mode only", .parent_oids = &.{oids[0]} }, &tree, .{ .kind = .head, .name = "mode_only" });
            try repo.patchAll(io, allocator, null);
            const moment = try repo.core.latestMoment();
            const snapshots = try rp.Repo(.xit, repo_opts).DB.CountedHashMap(.read_only).init((try moment.getCursor(hash.hashInt(repo_opts.hash, "commit-id->snapshot"))).?);
            try std.testing.expectEqualDeep(patch.CommitStats{ .first_parent_depth = 2, .files_changed = 1 }, (try repo.commitStats(io, allocator, .{ .oid = &mode_oid })).?);
            const before = (try snapshots.getCursor(try hash.hexToInt(repo_opts.hash, &oids[0]))).?;
            const after = (try snapshots.getCursor(try hash.hexToInt(repo_opts.hash, &mode_oid))).?;
            for ([_]patch.FileField{ .patch, .oid, .edit_set, .edit_list, .lines }) |field| {
                const path: []const rp.Repo(.xit, repo_opts).DB.PathPart(void) = &.{
                    .{ .hash_map_get = .{ .value = hash.hashInt(repo_opts.hash, "f.txt") } },
                    .{ .array_list_get = @backingInt(field) },
                };
                try std.testing.expectEqualDeep(try before.readPathSlot(void, path), try after.readPathSlot(void, path));
            }
        }
    }
    for ([_]usize{ 1, 2 }) |target| {
        const source = 3 - target;
        var merge = try repo.mergeAtRef(io, allocator, .{ .kind = .full, .action = .{ .new = .{ .algo = algo, .source = &.{.{ .oid = &oids[source] }} } } }, .{ .kind = .head, .name = names[target] }, null);
        defer merge.deinit();
        try std.testing.expect(merge.result == .conflict);
        const conflict = merge.result.conflict.conflicts.get("f.txt") orelse return error.ConflictNotFound;
        try std.testing.expectEqual(modes[0], @as(u32, @bitCast(conflict.base.?.mode)));
        try std.testing.expectEqual(modes[target], @as(u32, @bitCast(conflict.target.?.mode)));
        try std.testing.expectEqual(modes[source], @as(u32, @bitCast(conflict.source.?.mode)));
        try std.testing.expectEqual(oids[target], (try repo.readRef(io, .{ .kind = .head, .name = names[target] })).?);
    }
}

test "merge patch application" {
    try testMergePatchApplication(.patch, .multiple);
    try testMergePatchApplication(.diff3, .multiple);
    try testMergePatchApplication(.patch, .dependent);
    try testMergePatchApplication(.patch, .first_parents);
    try testMergePatchApplication(.patch, .second_parent);
}

fn testMergePatchApplication(algo: mrg.MergeAlgorithm, case: enum { multiple, dependent, first_parents, second_parent }) !void {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    const opts: rp.RepoOpts(.xit) = .{ .is_test = true };
    errdefer std.debug.print("patch application: {s}, {s}\n", .{ @tagName(case), @tagName(algo) });

    // create the temp dir
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const temp_path = try temp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(temp_path);

    const work_path = try std.Io.Dir.path.join(allocator, &.{ temp_path, "repo" });
    defer allocator.free(work_path);
    var repo = try rp.Repo(.xit, opts).init(io, allocator, .{ .path = work_path });
    defer repo.deinit(io, allocator);

    const initial = "a\nb\nc\nd\ne\nf\ng";
    try addFile(.xit, opts, &repo, io, allocator, "f.txt", initial);
    if (case == .multiple) try addFile(.xit, opts, &repo, io, allocator, "g.txt", initial);
    const root_oid = try repo.commit(io, allocator, .{ .message = "root", .timestamp = 1 });
    const base_oid = if (case == .second_parent) blk: {
        try addFile(.xit, opts, &repo, io, allocator, "f.txt", "a\nb\nc\nd\ne\nf\nbase");
        break :blk try repo.commit(io, allocator, .{ .message = "base", .timestamp = 2 });
    } else root_oid;
    try addFile(.xit, opts, &repo, io, allocator, "f.txt", if (case == .second_parent) "A\nb\nc\nd\ne\nf\nbase" else "A\nb\nc\nd\ne\nf\ng");
    if (case == .multiple) try addFile(.xit, opts, &repo, io, allocator, "g.txt", "target\nb\nc\nd\ne\nf\ng");
    _ = try repo.commit(io, allocator, .{ .message = "target", .timestamp = 3 });
    try repo.addBranch(io, .{ .name = "target" });

    const expected = switch (case) {
        .multiple, .dependent => blk: {
            // unrelated commits inherit the previous patch id, including the base's
            try addFile(.xit, opts, &repo, io, allocator, "f.txt", initial);
            if (case == .multiple) try addFile(.xit, opts, &repo, io, allocator, "g.txt", initial);
            try addFile(.xit, opts, &repo, io, allocator, "other.txt", "before");
            _ = try repo.commit(io, allocator, .{ .message = "unrelated before", .parent_oids = &.{root_oid}, .timestamp = 4 });
            const sources: []const []const u8 = if (case == .multiple) &.{
                "a\nb\nC\nd\ne\nf\ng",
                "a\nb\nC\nd\ne\nf\nG",
            } else &.{
                "a\nb\nnew\nc\nd\ne\nf\ng",
                "a\nb\nnew\nmore\nc\nd\ne\nf\ng",
            };
            for (sources, 0..) |source, i| {
                try addFile(.xit, opts, &repo, io, allocator, "f.txt", source);
                _ = try repo.commit(io, allocator, .{ .message = "source", .timestamp = 5 + i * 2 });
                try addFile(.xit, opts, &repo, io, allocator, "other.txt", source);
                // the files share a history but introduce different patches
                if (case == .multiple and i == 0) try addFile(.xit, opts, &repo, io, allocator, "g.txt", "a\nb\nc\nd\nsource\nf\ng");
                _ = try repo.commit(io, allocator, .{ .message = "unrelated after", .timestamp = 6 + i * 2 });
            }
            break :blk if (case == .multiple) "A\nb\nC\nd\ne\nf\nG" else "A\nb\nnew\nmore\nc\nd\ne\nf\ng";
        },
        .first_parents => blk: {
            try addFile(.xit, opts, &repo, io, allocator, "f.txt", "a\nb\nside\nd\ne\nf\ng");
            _ = try repo.commit(io, allocator, .{ .message = "side", .parent_oids = &.{root_oid}, .timestamp = 4 });
            try addFile(.xit, opts, &repo, io, allocator, "f.txt", "a\nb\nside\nmore\nd\ne\nf\ng");
            const side_oid = try repo.commit(io, allocator, .{ .message = "side follow-up", .timestamp = 5 });
            try addFile(.xit, opts, &repo, io, allocator, "f.txt", "a\nb\nc\nd\nE\nf\ng");
            var source_oid = try repo.commit(io, allocator, .{ .message = "source", .parent_oids = &.{root_oid}, .timestamp = 6 });
            // make the first-parent chain longer than the side chain.
            // reversing a breadth-first walk would put some children before their parents.
            for (0..3) |i| {
                source_oid = try repo.commit(io, allocator, .{ .message = "empty", .allow_empty = true, .timestamp = 7 + i });
            }
            // create a merge commit with a manual resolution.
            // we shouldn't apply the side branch's patches separately.
            try addFile(.xit, opts, &repo, io, allocator, "f.txt", "a\nb\nresolved\nd\nE\nf\ng");
            _ = try repo.commit(io, allocator, .{ .message = "resolved merge", .parent_oids = &.{ source_oid, side_oid }, .timestamp = 10 });
            try addFile(.xit, opts, &repo, io, allocator, "f.txt", "a\nb\nresolved\nfollow-up\nd\nE\nf\ng");
            _ = try repo.commit(io, allocator, .{ .message = "merge follow-up", .timestamp = 11 });
            break :blk "A\nb\nresolved\nfollow-up\nd\nE\nf\ng";
        },
        .second_parent => blk: {
            // root --- base --- target
            //    \       \
            //     source--merge---follow-up
            // the merge's first parent is source; base is its second parent
            try addFile(.xit, opts, &repo, io, allocator, "f.txt", "a\nb\nc\nd\nE\nf\ng");
            const source_oid = try repo.commit(io, allocator, .{ .message = "source", .parent_oids = &.{root_oid}, .timestamp = 4 });
            try addFile(.xit, opts, &repo, io, allocator, "f.txt", "a\nb\nc\nd\nE\nf\nbase");
            _ = try repo.commit(io, allocator, .{ .message = "merge", .parent_oids = &.{ source_oid, base_oid }, .timestamp = 5 });
            try addFile(.xit, opts, &repo, io, allocator, "f.txt", "a\nb\nC\nd\nE\nf\nbase");
            _ = try repo.commit(io, allocator, .{ .message = "follow-up", .timestamp = 6 });
            break :blk "A\nb\nC\nd\nE\nf\nbase";
        },
    };
    {
        var result = try repo.switchDir(io, allocator, .{ .target = .{ .ref = .{ .kind = .head, .name = "target" } } });
        defer result.deinit();
    }
    var merge = try repo.merge(io, allocator, .{ .kind = .full, .action = .{ .new = .{
        .algo = algo,
        .source = &.{.{ .ref = .{ .kind = .head, .name = "master" } }},
    } } }, null);
    defer merge.deinit();
    try std.testing.expectEqualStrings(&base_oid, &merge.base_oid);
    try std.testing.expect(merge.result == .success);
    const actual = try repo.core.work_dir.readFileAlloc(io, "f.txt", allocator, .limited(4096));
    defer allocator.free(actual);
    try std.testing.expectEqualStrings(expected, actual);
    if (case == .multiple) {
        const other = try repo.core.work_dir.readFileAlloc(io, "g.txt", allocator, .limited(4096));
        defer allocator.free(other);
        try std.testing.expectEqualStrings("target\nb\nc\nd\nsource\nf\ng", other);
    }
}

test "applied patches" {
    try testAppliedPatches(.repeat);
    try testAppliedPatches(.history);
    try testAppliedPatches(.later_edit);
    try testAppliedPatches(.conflict);
    try testAppliedPatches(.rollback);
    try testAppliedPatches(.merge);
    try testAppliedPatches(.stale_oid);
    try testMergeEdits(.{ .name = "shared replacement with context", .rebuild = true, .shared_gaps = true, .target = &.{ "a\nB\nc\nd\ne", "longer\nB\nc\nd\ne" }, .source = &.{"a\nB\nc\nd\nE"}, .shared_edits = 1, .expected = &.{.{ .text = "longer\nB\nc\nd\nE" }} });
    try testMergeEdits(.{ .name = "shared insertion with context", .target = &.{ "longer\nb\nc\nd\ne", "longer\nb\nX\nc\nd\ne" }, .source = &.{"a\nb\nX\nc\nd\nE"}, .shared_edits = 1, .expected = &.{.{ .text = "longer\nb\nX\nc\nd\nE" }} });
    try testMergeEdits(.{ .name = "different locations", .target = &.{"a\nX\nb\nc\nd\ne"}, .source = &.{"a\nb\nc\nX\nd\ne"}, .shared_edits = 0, .expected = &.{.{ .text = "a\nX\nb\nc\nX\nd\ne" }} });
    try testMergeEdits(.{ .name = "reinsertion", .max_position_depth = 3, .target = &.{ "a\nb\nX\nc\nd\ne", "a\nb\nY\nc\nd\ne", "a\nb\nc\nd\ne", "a\nb\nX\nc\nd\ne", "a\nb\nc\nd\ne", "a\nb\nX\nc\nd\ne" }, .source = &.{"a\nb\nc\nd\nE"}, .shared_edits = 0, .expected = &.{.{ .text = "a\nb\nX\nc\nd\nE" }} });
    try testMergeEdits(.{ .name = "delete earlier insertion", .target = &.{ "a\nb\nX\nc\nd\ne", "a\ne", "a\nE" }, .source = &.{"A\nb\nc\nd\ne"}, .expected = &.{.{ .text = "A\nE" }} });
    try testMergeEdits(.{ .name = "partially delete earlier insertion", .target = &.{ "a\nb\nX\nY\nc\nd\ne", "a\nY\nc\nd\ne", "a\nY\nc\nd\nE" }, .source = &.{"A\nb\nc\nd\ne"}, .expected = &.{.{ .text = "A\nY\nc\nd\nE" }} });
    try testMergeEdits(.{ .name = "delete earlier replacement", .target = &.{ "a\nb\nX\nc\nd\ne", "a\nb\nY\nc\nd\ne", "a\ne", "a\nE" }, .source = &.{"A\nb\nc\nd\ne"}, .expected = &.{.{ .text = "A\nE" }} });
    try testMergeEdits(.{ .name = "delete around removed insertion", .target = &.{ "a\nb\nX\nc\nd\ne", "a\nb\nc\nd\ne", "a\ne", "a\nE" }, .source = &.{"A\nb\nc\nd\ne"}, .expected = &.{.{ .text = "A\nE" }} });
    try testMergeEdits(.{ .name = "neighboring replacement preserves gap", .target = &.{ "a\nB\nc\nd\ne", "a\nB\nX\nc\nd\ne" }, .source = &.{"a\nb\nX\nc\nd\nE"}, .shared_edits = 1, .expected = &.{.{ .text = "a\nB\nX\nc\nd\nE" }} });
    try testMergeEdits(.{ .name = "shared deletion with context", .target = &.{ "a\nc\nd\ne", "A\nc\nd\ne" }, .source = &.{"a\nc\nd\nE"}, .shared_edits = 1, .expected = &.{.{ .text = "A\nc\nd\nE" }} });
    try testMergeEdits(.{ .name = "reordered deletions", .base = "a\ne", .rebuild = true, .max_position_depth = 3, .target = &.{ "a\nb\nc\nd\ne", "a\nb\nd\ne", "a\nd\ne", "a\ne", "a\nX\ne", "A\nX\ne" }, .source = &.{ "a\nb\nc\nd\ne", "a\nb\nd\ne", "a\nb\ne", "a\ne", "a\nX\ne", "a\nX\nE" }, .shared_edits = 5, .expected = &.{.{ .text = "A\nX\nE" }} });
    try testMergeEdits(.{ .name = "beginning and end", .max_position_depth = 3, .target = &.{ "X\na\nb\nc\nd\ne\nY", "a\nb\nc\nd\ne", "X\na\nb\nc\nd\ne\nY" }, .source = &.{"a\nB\nc\nd\ne"}, .expected = &.{.{ .text = "X\na\nB\nc\nd\ne\nY" }} });
    try testMergeEdits(.{ .name = "editing a replacement", .target = &.{ "a\nu\nv\nc\nd\ne", "a\nu\nx\nv\nc\nd\ne", "a\np\nq\nx\nv\nc\nd\ne" }, .source = &.{"A\nb\nc\nd\ne"}, .expected = &.{.{ .text = "A\np\nq\nx\nv\nc\nd\ne" }} });
    try testMergeEdits(.{ .name = "insertions in nested replacement", .target = &.{ "a\nu\nv\nd\ne", "a\nx\ny\nv\nd\ne", "a\nx\ny\nw\nv\nd\ne" }, .source = &.{ "a\nu\nv\nd\ne", "a\nx\ny\nv\nd\ne", "a\nx\nz\ny\nv\nd\ne" }, .expected = &.{.{ .text = "a\nx\nz\ny\nw\nv\nd\ne" }} });
    try testMergeEdits(.{ .name = "large edit record", .shared_gaps = true, .target = &.{"a\n" ++ repeat("B", 6000) ++ "\nc\nd\ne"}, .source = &.{"a\nb\nc\nd\nE"}, .expected = &.{.{ .text = "a\n" ++ repeat("B", 6000) ++ "\nc\nd\nE" }} });
    try testMergeEdits(.{ .name = "large edit list", .rebuild = true, .base = repeat("a\nb\n", 220) ++ "c\nd", .target = &.{ repeat("A\nb\n", 220) ++ "c\nd", repeat("A\nb\n", 110) ++ "X\n" ++ repeat("A\nb\n", 110) ++ "c\nd" }, .source = &.{repeat("a\nb\n", 220) ++ "c\nD"}, .expected = &.{.{ .text = repeat("A\nb\n", 110) ++ "X\n" ++ repeat("A\nb\n", 110) ++ "c\nD" }} });
    try testMergeEdits(.{ .name = "chunk sharing", .shared_chunks = true, .base = repeat("a\nb\n", 220) ++ "c\nd", .target = &.{repeat("a\nb\n", 110) ++ "X\nb\n" ++ repeat("a\nb\n", 109) ++ "c\nd"}, .source = &.{repeat("a\nb\n", 220) ++ "c\nD"}, .expected = &.{.{ .text = repeat("a\nb\n", 110) ++ "X\nb\n" ++ repeat("a\nb\n", 109) ++ "c\nD" }} });
}

fn testAppliedPatches(case: enum { repeat, history, later_edit, conflict, rollback, merge, stale_oid }) !void {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    const opts: rp.RepoOpts(.xit) = .{ .is_test = true };
    const DB = rp.Repo(.xit, opts).DB;
    errdefer std.debug.print("applied patches: {s}\n", .{@tagName(case)});

    // create the temp dir
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const temp_path = try temp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(temp_path);

    const work_path = try std.Io.Dir.path.join(allocator, &.{ temp_path, "repo" });
    defer allocator.free(work_path);
    var repo = try rp.Repo(.xit, opts).init(io, allocator, .{ .path = work_path });
    defer repo.deinit(io, allocator);

    // both files should share patch ids, but track their application separately
    const paths = [_][]const u8{ "a.txt", "b.txt" };
    if (case == .history) {
        // a long history of replacements, which an application must handle within a small budget
        var old_text: [8192]u8 = @splat('x');
        for (0..64) |i| {
            _ = try std.mem.print(old_text[0..8], "{d:0>8}", .{i});
            for (paths) |path| try addFile(.xit, opts, &repo, io, allocator, path, &old_text);
            _ = try repo.commit(io, allocator, .{ .message = "old text", .timestamp = 0 });
        }
        // the root below inserts a line after this replacement history
        for (paths) |path| try addFile(.xit, opts, &repo, io, allocator, path, "a\nb\nc\nd");
        _ = try repo.commit(io, allocator, .{ .message = "text", .timestamp = 0 });
    }

    for (paths) |path| try addFile(.xit, opts, &repo, io, allocator, path, "a\nb\nc\nd\ne");
    const root_oid = try repo.commit(io, allocator, .{ .message = "root", .timestamp = 1 });
    for (paths) |path| try addFile(.xit, opts, &repo, io, allocator, path, "a\nB\nc\nd\ne");
    const target_oid = try repo.commit(io, allocator, .{ .message = "target", .timestamp = 2 });
    try repo.addBranch(io, .{ .name = "target" });
    const source_content = switch (case) {
        .later_edit => "a\nBB\nc\nd\ne",
        else => "a\nb\nc\nd\nE",
    };
    for (paths) |path| try addFile(.xit, opts, &repo, io, allocator, path, source_content);
    const source_oid = try repo.commit(io, allocator, .{
        .message = "source",
        .parent_oids = &.{if (case == .later_edit) target_oid else root_oid},
        .timestamp = 3,
    });
    const third_oid = if (case == .conflict or case == .history) blk: {
        try repo.addBranch(io, .{ .name = "source" });
        for (paths) |path| try addFile(.xit, opts, &repo, io, allocator, path, "a\nthird\nc\nd\ne");
        break :blk try repo.commit(io, allocator, .{ .message = "third", .parent_oids = &.{root_oid}, .timestamp = 4 });
    } else null;
    try repo.patchAll(io, allocator, null);
    if (case == .history) _ = try repo.garbageCollect(io, allocator, .{}, null);

    if (case == .stale_oid) {
        // a snapshot that names the wrong blob must not be diffed against
        const Corrupt = struct {
            oid: [hash.hexLen(opts.hash)]u8,

            pub fn run(ctx: @This(), cursor: *DB.Cursor(.read_write)) !void {
                const moment = try DB.HashMap(.read_write).init(cursor.*);
                const snapshots = try DB.CountedHashMap(.read_write).init(try moment.putCursor(hash.hashInt(opts.hash, "commit-id->snapshot")));
                const snapshot = try DB.HashMap(.read_write).init(try snapshots.putCursor(try hash.hexToInt(opts.hash, &ctx.oid)));
                const fields = try DB.ArrayList(.read_write).init(try snapshot.putCursor(hash.hashInt(opts.hash, paths[0])));
                try fields.put(@backingInt(patch.FileField.oid), .{ .bytes = &@as([hash.byteLen(opts.hash)]u8, @splat(1)) });
            }
        };
        const history = try DB.ArrayList(.read_write).init(repo.core.db.rootCursor());
        try history.appendContext(.{ .slot = try history.getSlot(-1) }, Corrupt{ .oid = target_oid });
        for (paths) |path| try addFile(.xit, opts, &repo, io, allocator, path, "a\nB\nc\nd\nE");
        _ = try repo.commit(io, allocator, .{ .message = "stale", .parent_oids = &.{target_oid}, .timestamp = 5 });
        try std.testing.expectError(error.SnapshotBlobMismatch, repo.patchAll(io, allocator, null));
        return;
    }

    if (case == .merge) {
        // missing cache data should allow a merge, but damaged patches must fail.
        const Metadata = enum { stats_map, stats, invalid_stats, missing_patch, missing_edit };
        const MergeCtx = struct {
            core: *rp.Repo(.xit, opts).Core,
            source_oid: [hash.hexLen(opts.hash)]u8,
            metadata: Metadata,

            pub fn run(ctx: @This(), cursor: *DB.Cursor(.read_write)) !void {
                var moment = try DB.HashMap(.read_write).init(cursor.*);
                const state: rp.Repo(.xit, opts).State(.read_write) = .{ .core = ctx.core, .extra = .{ .moment = &moment } };
                const stats_key = hash.hashInt(opts.hash, patch.COMMIT_ID_TO_STATS_KEY);
                switch (ctx.metadata) {
                    .stats_map => {
                        _ = try moment.remove(stats_key);
                    },
                    .stats, .invalid_stats => {
                        const stats = try DB.CountedHashMap(.read_write).init(try moment.putCursor(stats_key));
                        const id = try hash.hexToInt(opts.hash, &ctx.source_oid);
                        if (ctx.metadata == .stats) {
                            _ = try stats.remove(id);
                        } else try stats.put(id, .{ .bytes = "bad" });
                    },
                    .missing_patch, .missing_edit => {
                        const entry = (try moment.cursor.readPath(void, &.{
                            .{ .hash_map_get = .{ .value = hash.hashInt(opts.hash, "commit-id->snapshot") } },
                            .{ .hash_map_get = .{ .value = try hash.hexToInt(opts.hash, &ctx.source_oid) } },
                            .{ .hash_map_get = .{ .value = hash.hashInt(opts.hash, paths[0]) } },
                            .{ .array_list_get = @backingInt(patch.FileField.patch) },
                        })).?;
                        var bytes: [hash.byteLen(opts.hash)]u8 = undefined;
                        _ = try entry.readBytes(&bytes);
                        const patches = try DB.CountedHashMap(.read_write).init(try moment.putCursor(hash.hashInt(opts.hash, "patch-id->edit-list")));
                        const id = hash.bytesToInt(opts.hash, &bytes);
                        if (ctx.metadata == .missing_patch) {
                            _ = try patches.remove(id);
                        } else {
                            _ = try (try patches.getCursor(id)).?.readBytes(&bytes);
                            const edits = try DB.CountedHashMap(.read_write).init(try moment.putCursor(hash.hashInt(opts.hash, "edit-id->edit")));
                            _ = try edits.remove(hash.bytesToInt(opts.hash, &bytes));
                        }
                    },
                }
                const result = mrg.Merge(.xit, opts).init(state, io, allocator, .{ .kind = .full, .action = .{ .new = .{ .algo = .patch, .source = &.{.{ .oid = &ctx.source_oid }} } } }, .{ .kind = .head, .name = "target" }, null);
                switch (ctx.metadata) {
                    .invalid_stats => try std.testing.expectError(error.InvalidCommitStats, result),
                    .missing_patch => try std.testing.expectError(error.PatchNotFound, result),
                    .missing_edit => try std.testing.expectError(error.EditNotFound, result),
                    else => {
                        var merge = try result;
                        defer merge.deinit();
                        try std.testing.expect(merge.result == .success);
                        for (paths) |path| {
                            var reader = try obj.ObjectReader(.xit, opts).init(state.readOnly(), io, allocator, &std.fmt.bytesToHex(merge.changes.get(path).?.new.?.oid, .lower));
                            defer reader.deinit();
                            var text: [9]u8 = undefined;
                            try reader.interface.readSliceAll(&text);
                            try std.testing.expectEqualStrings("a\nB\nc\nd\nE", &text);
                        }
                    },
                }
                // restore the metadata and target ref before the next merge.
                return error.CancelTransaction;
            }
        };
        const history = try DB.ArrayList(.read_write).init(repo.core.db.rootCursor());
        for ([_]Metadata{ .stats_map, .stats, .invalid_stats, .missing_patch, .missing_edit }) |metadata| {
            errdefer std.debug.print("merge metadata: {s}\n", .{@tagName(metadata)});
            try std.testing.expectError(error.CancelTransaction, history.appendContext(.{ .slot = try history.getSlot(-1) }, MergeCtx{ .core = &repo.core, .source_oid = source_oid, .metadata = metadata }));
        }
        var result = try repo.switchDir(io, allocator, .{ .target = .{ .ref = .{ .kind = .head, .name = "target" } } });
        defer result.deinit();
        var merge = try repo.merge(io, allocator, .{ .kind = .full, .action = .{ .new = .{ .algo = .patch, .source = &.{.{ .oid = &source_oid }} } } }, null);
        defer merge.deinit();
        try std.testing.expect(merge.result == .success);
        for (paths) |path| {
            const content = try repo.core.work_dir.readFileAlloc(io, path, allocator, .limited(4096));
            defer allocator.free(content);
            try std.testing.expectEqualStrings("a\nB\nc\nd\nE", content);
        }
        return;
    }

    const Ctx = struct {
        case: @TypeOf(case),
        snapshot_oid: [hash.hexLen(opts.hash)]u8,
        patch_oid: [hash.hexLen(opts.hash)]u8,
        third_oid: ?[hash.hexLen(opts.hash)]u8,
        corruption: enum { count, gap, placement, text_hash } = .count,

        pub fn run(ctx: @This(), cursor: *DB.Cursor(.read_write)) !void {
            var moment = try DB.HashMap(.read_write).init(cursor.*);
            const snapshots = try DB.CountedHashMap(.read_only).init((try moment.getCursor(hash.hashInt(opts.hash, "commit-id->snapshot"))).?);
            const original = (try snapshots.getCursor(try hash.hexToInt(opts.hash, &ctx.snapshot_oid))).?;
            var snapshot_cursor = try moment.putCursor(hash.hashInt(opts.hash, "test-patch-snapshot"));
            try snapshot_cursor.write(.{ .slot = try original.slot() });
            const snapshot = try DB.HashMap(.read_write).init(snapshot_cursor);
            const patch_snapshot = (try snapshots.getCursor(try hash.hexToInt(opts.hash, &ctx.patch_oid))).?;
            var patch_ids: [2][hash.byteLen(opts.hash)]u8 = undefined;
            for (paths, &patch_ids) |path, *patch_id| {
                const patch_cursor = (try patch_snapshot.readPath(void, &.{
                    .{ .hash_map_get = .{ .value = hash.hashInt(opts.hash, path) } },
                    .{ .array_list_get = @backingInt(patch.FileField.patch) },
                })).?;
                _ = try patch_cursor.readBytes(patch_id);
            }
            try std.testing.expectEqualSlices(u8, &patch_ids[0], &patch_ids[1]);
            const patch_id = hash.bytesToInt(opts.hash, &patch_ids[0]);
            const path_hash = hash.hashInt(opts.hash, paths[0]);

            const edit_list = (try moment.cursor.readPath(void, &.{
                .{ .hash_map_get = .{ .value = hash.hashInt(opts.hash, "patch-id->edit-list") } },
                .{ .hash_map_get = .{ .value = patch_id } },
            })).?;
            const edit_bytes = try edit_list.readBytesAlloc(allocator, opts.max_read_size);
            defer allocator.free(edit_bytes);
            const edit_id = std.mem.readInt(hash.HashInt(opts.hash), edit_bytes[0..comptime hash.byteLen(opts.hash)], .big);
            if (ctx.case == .rollback) {
                // a malformed edit must leave the original snapshot intact
                const records = try DB.CountedHashMap(.read_write).init(try moment.putCursor(hash.hashInt(opts.hash, "edit-id->edit")));
                switch (ctx.corruption) {
                    .count => try records.put(edit_id, .{ .bytes = "\xff\xff\xff\xff" }),
                    .gap => try records.put(edit_id, .{ .bytes = "\x00\x00\x00\x00" ++ "\x00\x00\x00\x01x" ++ "\xff\xff\xff\xff" }),
                    .placement, .text_hash => {
                        // the returned allocation is owned by this test.
                        const bytes = @constCast(try (try records.getCursor(edit_id)).?.readBytesAlloc(allocator, opts.max_read_size));
                        defer allocator.free(bytes);
                        // a removal count, one line id, and an inserted-line count precede the text hash
                        const text_hash_offset = 4 + hash.byteLen(opts.hash) + 4 + 4;
                        if (ctx.corruption == .placement) {
                            std.mem.writeInt(u32, bytes[text_hash_offset + hash.byteLen(opts.hash) ..][0..4], 1, .big);
                        } else bytes[text_hash_offset] ^= 1;
                        try records.put(edit_id, .{ .bytes = bytes });
                    },
                }
            }
            var memory: [256 * 1024]u8 = undefined;
            var fixed = std.heap.FixedBufferAllocator.init(&memory);
            const patch_allocator = if (ctx.case == .history) fixed.allocator() else allocator;
            var read_moment = moment.readOnly();
            if (ctx.case != .later_edit) {
                const size_before = try cursor.db.core.length();
                var application = try patch.applyPatches(opts, &read_moment, snapshot.cursor.readOnly(), null, patch_allocator, paths[0], &.{patch_id});
                defer application.deinit(patch_allocator);
                try std.testing.expectEqual(size_before, try cursor.db.core.length());
                // a one-line replacement leaves every gap as it was
                try application.save(&snapshot, patch_allocator, try hash.hexToInt(opts.hash, &ctx.patch_oid), paths[0], application.file.gaps);
            }
            const membership = try snapshot.cursor.readPath(void, &.{
                .{ .hash_map_get = .{ .value = path_hash } },
                .{ .array_list_get = @backingInt(patch.FileField.edit_set) },
                .{ .hash_map_get = .{ .key = edit_id } },
            });
            try std.testing.expect(membership != null);
            if (ctx.third_oid) |oid| {
                const third_patch = (try moment.cursor.readPath(void, &.{
                    .{ .hash_map_get = .{ .value = hash.hashInt(opts.hash, "commit-id->snapshot") } },
                    .{ .hash_map_get = .{ .value = try hash.hexToInt(opts.hash, &oid) } },
                    .{ .hash_map_get = .{ .value = path_hash } },
                    .{ .array_list_get = @backingInt(patch.FileField.patch) },
                })).?;
                var id: [hash.byteLen(opts.hash)]u8 = undefined;
                _ = try third_patch.readBytes(&id);
                var application = try patch.applyPatches(opts, &read_moment, snapshot.cursor.readOnly(), null, patch_allocator, paths[0], &.{hash.bytesToInt(opts.hash, &id)});
                defer application.deinit(patch_allocator);
                try std.testing.expectEqual(1, application.file.regions.items.len);
                try std.testing.expectEqual(6, application.file.lines.items.len);
                try std.testing.expectError(error.ConflictedPatchApplication, application.save(&snapshot, patch_allocator, try hash.hexToInt(opts.hash, &oid), paths[0], application.file.gaps));
            }
            const line_list = try snapshot.cursor.readPathSlot(void, &.{
                .{ .hash_map_get = .{ .value = path_hash } },
                .{ .array_list_get = @backingInt(patch.FileField.lines) },
            });
            try std.testing.expect(line_list != null and line_list.?.tag != .none);

            // freezing forces any writes to copy existing data.
            // applying the patch again should make no changes at all.
            try cursor.db.freeze();
            const size_before = try cursor.db.core.length();
            var application = try patch.applyPatches(opts, &read_moment, snapshot.cursor.readOnly(), null, patch_allocator, paths[0], &.{patch_id});
            defer application.deinit(patch_allocator);
            try std.testing.expectEqual(0, application.edits.count());
            try application.save(&snapshot, patch_allocator, try hash.hexToInt(opts.hash, &ctx.patch_oid), paths[0], application.file.gaps);
            try std.testing.expectEqual(size_before, try cursor.db.core.length());
            const line_list_after = try snapshot.cursor.readPathSlot(void, &.{
                .{ .hash_map_get = .{ .value = path_hash } },
                .{ .array_list_get = @backingInt(patch.FileField.lines) },
            });
            try std.testing.expectEqualDeep(line_list, line_list_after);
        }
    };
    const ctx = Ctx{
        .third_oid = third_oid,
        .case = case,
        .snapshot_oid = if (case == .later_edit) source_oid else target_oid,
        .patch_oid = if (case == .later_edit) target_oid else source_oid,
    };
    const before = try repo.core.latestMoment();
    try repo.core.db_file.lock(io, .exclusive);
    defer repo.core.db_file.unlock(io);
    const history = try DB.ArrayList(.read_write).init(repo.core.db.rootCursor());
    if (case == .rollback) {
        for ([_]@TypeOf(ctx.corruption){ .count, .gap, .placement, .text_hash }) |corruption| {
            var corrupt_ctx = ctx;
            corrupt_ctx.corruption = corruption;
            try std.testing.expectError(if (corruption == .gap) error.InvalidGapList else error.InvalidEdit, history.appendContext(.{ .slot = try history.getSlot(-1) }, corrupt_ctx));
            const after = try repo.core.latestMoment();
            try std.testing.expectEqualDeep(try before.cursor.slot(), try after.cursor.slot());
        }
    } else {
        try history.appendContext(.{ .slot = try history.getSlot(-1) }, ctx);
    }
}

test "replacing a line above nested lines" {
    try testNestedLineOrder();
}

// lines inserted in a gap with no room nest under the line before them.
// a later replacement of that line must be placed before those nested lines,
// so the patch it belongs to produces the lines in the order the diff found.
fn testNestedLineOrder() !void {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    const opts: rp.RepoOpts(.xit) = .{ .is_test = true };
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const work_path = try temp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(work_path);
    var repo = try rp.Repo(.xit, opts).init(io, allocator, .{ .path = work_path });
    defer repo.deinit(io, allocator);

    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    var lines: std.ArrayList([]const u8) = .empty;
    defer lines.deinit(allocator);
    try lines.appendSlice(allocator, &.{ "first", "last" });
    {
        const content = try std.mem.join(allocator, "\n", lines.items);
        defer allocator.free(content);
        try addFile(.xit, opts, &repo, io, allocator, "f.txt", content);
        _ = try repo.commit(io, allocator, .{ .message = "root" });
    }

    // the first commit spaces the lines a stride apart, and each insertion
    // after the first line divides the room left in its gap by sixteen. after
    // eight rounds the first two lines have adjacent positions.
    for (0..8) |round| {
        for (0..15) |i| {
            try lines.insert(allocator, 1, try arena.allocator().print("line {d}", .{round * 15 + i}));
        }
        const content = try std.mem.join(allocator, "\n", lines.items);
        defer allocator.free(content);
        try addFile(.xit, opts, &repo, io, allocator, "f.txt", content);
        _ = try repo.commit(io, allocator, .{ .message = "fill the gap" });
    }

    // with no room left, these lines nest under the first line
    {
        try lines.insert(allocator, 1, "nested two");
        try lines.insert(allocator, 1, "nested one");
        const content = try std.mem.join(allocator, "\n", lines.items);
        defer allocator.free(content);
        try addFile(.xit, opts, &repo, io, allocator, "f.txt", content);
        _ = try repo.commit(io, allocator, .{ .message = "nest lines" });
    }

    // the replacement must end up before the nested lines, not among them
    {
        lines.items[0] = "third";
        try lines.insert(allocator, 0, "second");
        try lines.insert(allocator, 0, "replaced");
        const content = try std.mem.join(allocator, "\n", lines.items);
        defer allocator.free(content);
        try addFile(.xit, opts, &repo, io, allocator, "f.txt", content);
        _ = try repo.commit(io, allocator, .{ .message = "replace the first line" });
    }

    try repo.patchAll(io, allocator, null);
}

const EditMergeCase = struct {
    name: []const u8,
    base: []const u8 = "a\nb\nc\nd\ne",
    target: []const []const u8,
    source: []const []const u8,
    expected: []const union(enum) {
        text: []const u8,
        conflict: [3]?[]const u8,
    },
    shared_edits: ?usize = null,
    shared_gaps: bool = false,
    shared_chunks: bool = false,
    max_position_depth: ?usize = null,
    pick: bool = false,
    rebuild: bool = false,
};

fn testMergeEdits(case: EditMergeCase) !void {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    const opts: rp.RepoOpts(.xit) = .{ .is_test = true };
    errdefer std.debug.print("merge edits: {s}\n", .{case.name});
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const temp_path = try temp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(temp_path);

    // check both directions, including the order of conflict alternatives
    for ([_]bool{ false, true }) |reverse| {
        if (case.pick and reverse) continue;
        const work_path = try std.Io.Dir.path.join(allocator, &.{ temp_path, if (reverse) "reverse" else "forward" });
        defer allocator.free(work_path);
        var repo = try rp.Repo(.xit, opts).init(io, allocator, .{ .path = work_path });
        defer repo.deinit(io, allocator);
        try addFile(.xit, opts, &repo, io, allocator, "f", case.base);
        const base_oid = try repo.commit(io, allocator, .{ .message = "base", .timestamp = 1 });
        const names = [_][]const u8{ "target", "source" };
        var oids: [2][hash.hexLen(opts.hash)]u8 = undefined;
        for ([_][]const []const u8{ case.target, case.source }, 0..) |history, side| {
            var parent = base_oid;
            for (history, 0..) |content, i| {
                try addFile(.xit, opts, &repo, io, allocator, "f", content);
                parent = try repo.commit(io, allocator, .{ .message = "edit", .parent_oids = &.{parent}, .timestamp = 2 + side * 100 + i });
                // each generated snapshot must reproduce the committed text
                try repo.patchAll(io, allocator, null);
                var moment = try repo.core.latestMoment();
                const snapshot = (try moment.cursor.readPath(void, &.{
                    .{ .hash_map_get = .{ .value = hash.hashInt(opts.hash, "commit-id->snapshot") } },
                    .{ .hash_map_get = .{ .value = try hash.hexToInt(opts.hash, &parent) } },
                })).?;
                var file = try patch.File(opts).load(&moment, snapshot, allocator, hash.hashInt(opts.hash, "f"));
                defer file.deinit();
                // patch creation already checked the ids against the blob's lines, in order
                try std.testing.expectEqual(std.mem.count(u8, content, "\n") + 1, file.lines.items.len);
                if (case.max_position_depth) |depth| {
                    for (file.lines.items) |line| try std.testing.expect(line.position.len <= depth * (hash.byteLen(opts.hash) + 8));
                }
            }
            oids[side] = parent;
            try repo.addBranch(io, .{ .name = names[side] });
        }
        try repo.patchAll(io, allocator, null);
        if (case.rebuild) {
            const DB = rp.Repo(.xit, opts).DB;
            const before = try repo.core.latestMoment();
            const Rebuild = struct {
                pub fn run(_: @This(), cursor: *DB.Cursor(.read_write)) !void {
                    const moment = try DB.HashMap(.read_write).init(cursor.*);
                    _ = try moment.remove(hash.hashInt(opts.hash, "commit-id->snapshot"));
                }
            };
            const history = try DB.ArrayList(.read_write).init(repo.core.db.rootCursor());
            try history.appendContext(.{ .slot = try history.getSlot(-1) }, Rebuild{});
            try repo.patchAll(io, allocator, null);
            const after = try repo.core.latestMoment();
            for (oids) |oid| {
                for ([_]patch.FileField{ .patch, .lines }) |field| {
                    var bytes: [2][]const u8 = .{ &.{}, &.{} };
                    defer for (bytes) |value| allocator.free(value);
                    for ([_]DB.HashMap(.read_only){ before, after }, &bytes) |moment, *value| {
                        const cursor = (try moment.cursor.readPath(void, &.{
                            .{ .hash_map_get = .{ .value = hash.hashInt(opts.hash, "commit-id->snapshot") } },
                            .{ .hash_map_get = .{ .value = try hash.hexToInt(opts.hash, &oid) } },
                            .{ .hash_map_get = .{ .value = hash.hashInt(opts.hash, "f") } },
                            .{ .array_list_get = @backingInt(field) },
                        })).?;
                        if (field == .lines) {
                            var buffer = std.Io.Writer.Allocating.init(allocator);
                            defer buffer.deinit();
                            const list = try DB.LinkedArrayList(.read_only).init(cursor);
                            var iter = try list.iterator();
                            while (try iter.next()) |entry| {
                                const bytes_value = try entry.readBytesAlloc(allocator, null);
                                defer allocator.free(bytes_value);
                                try buffer.writer.writeAll(bytes_value);
                            }
                            value.* = try buffer.toOwnedSlice();
                        } else value.* = try cursor.readBytesAlloc(allocator, opts.max_read_size);
                    }
                    try std.testing.expectEqualSlices(u8, bytes[0], bytes[1]);
                }
            }
        }
        // compare the stored lines, gaps, and applied edits between branches
        if (case.shared_edits != null or case.shared_gaps or case.shared_chunks) {
            const DB = rp.Repo(.xit, opts).DB;
            const moment = try repo.core.latestMoment();
            var files: [2]DB.ArrayList(.read_only) = undefined;
            for (oids, &files) |oid, *fields| {
                fields.* = try DB.ArrayList(.read_only).init((try moment.cursor.readPath(void, &.{
                    .{ .hash_map_get = .{ .value = hash.hashInt(opts.hash, "commit-id->snapshot") } },
                    .{ .hash_map_get = .{ .value = try hash.hexToInt(opts.hash, &oid) } },
                    .{ .hash_map_get = .{ .value = hash.hashInt(opts.hash, "f") } },
                })).?);
            }
            if (case.shared_gaps) {
                // the line ids differ between branches, but the gaps between them don't
                var loaded: [2]patch.File(opts) = undefined;
                for (oids, &loaded) |oid, *file| {
                    const snapshot = (try moment.cursor.readPath(void, &.{
                        .{ .hash_map_get = .{ .value = hash.hashInt(opts.hash, "commit-id->snapshot") } },
                        .{ .hash_map_get = .{ .value = try hash.hexToInt(opts.hash, &oid) } },
                    })).?;
                    file.* = try patch.File(opts).load(&moment, snapshot, allocator, hash.hashInt(opts.hash, "f"));
                }
                defer for (&loaded) |*file| file.deinit();
                try std.testing.expectEqualDeep(loaded[0].gaps, loaded[1].gaps);
            }
            if (case.shared_chunks) {
                var slots = std.AutoHashMap(u64, void).init(allocator);
                defer slots.deinit();
                var lists: [2]DB.LinkedArrayList(.read_only) = undefined;
                for (files, &lists) |fields, *list| list.* = try DB.LinkedArrayList(.read_only).init((try fields.getCursor(@backingInt(patch.FileField.lines))).?);
                var left = try lists[0].iterator();
                while (try left.next()) |entry| try slots.put((try entry.slot()).value, {});
                var shared: usize = 0;
                var right = try lists[1].iterator();
                while (try right.next()) |entry| {
                    if (slots.contains((try entry.slot()).value)) shared += 1;
                }
                try std.testing.expect(shared > 0);
                try std.testing.expect(shared < try lists[0].count());
            }
            if (case.shared_edits) |expected| {
                var edits: [2]DB.HashSet(.read_only) = undefined;
                for (files, &edits) |fields, *set| {
                    set.* = try DB.HashSet(.read_only).init((try fields.getCursor(@backingInt(patch.FileField.edit_set))).?);
                }
                var shared: usize = 0;
                var edit_iter = try edits[0].iterator();
                while (try edit_iter.next()) |entry| {
                    if (try edits[1].getSlot((try entry.readKeyValuePair()).hash) != null) shared += 1;
                }
                try std.testing.expectEqual(expected + 1, shared);
            }
        }
        const target = names[@intFromBool(reverse)];
        const source = names[@intFromBool(!reverse)];
        var switched = try repo.switchDir(io, allocator, .{ .target = .{ .ref = .{ .kind = .head, .name = target } } });
        defer switched.deinit();
        var merge = try repo.merge(io, allocator, .{ .kind = if (case.pick) .pick else .full, .action = .{ .new = .{ .algo = .patch, .source = &.{.{ .ref = .{ .kind = .head, .name = source } }} } } }, null);
        defer merge.deinit();
        var arena = std.heap.ArenaAllocator.init(allocator);
        defer arena.deinit();
        const a = arena.allocator();
        var expected: std.ArrayList([]const u8) = .empty;
        var conflict = false;
        for (case.expected) |chunk| switch (chunk) {
            .text => |content| try expected.append(a, content),
            .conflict => |sides| {
                conflict = true;
                try expected.append(a, try a.print("<<<<<<< target ({s})", .{target}));
                if (sides[if (reverse) 2 else 1]) |content| try expected.append(a, content);
                try expected.append(a, try a.print("||||||| base ({s})", .{merge.base_oid}));
                if (sides[0]) |content| try expected.append(a, content);
                try expected.append(a, "=======");
                if (sides[if (reverse) 1 else 2]) |content| try expected.append(a, content);
                try expected.append(a, try a.print(">>>>>>> source ({s})", .{source}));
            },
        };
        try std.testing.expectEqual(conflict, merge.result == .conflict);
        const content = try repo.core.work_dir.readFileAlloc(io, "f", allocator, .limited(64 * 1024));
        defer allocator.free(content);
        try std.testing.expectEqualStrings(try std.mem.join(a, "\n", expected.items), content);
    }
}

test "merge conflict edits" {
    try testMergeEdits(.{ .name = "replacement inside deletion", .target = &.{"a\ne"}, .source = &.{ "a\nb\nX\nY\nc\nd\ne", "a\nb\nP\nQ\nc\nd\ne" }, .expected = &.{ .{ .text = "a" }, .{ .conflict = .{ "b\nc\nd", null, "b\nP\nQ\nc\nd" } }, .{ .text = "e" } } });
    // each step inserts a line right after "a", halving the room before the
    // previous one. after 31 steps a single line still fits, two don't.
    const narrowing = comptime blk: {
        var steps: [31][]const u8 = undefined;
        var content: []const u8 = "a\nb";
        for (&steps, 0..) |*step, i| {
            content = std.fmt.comptimePrint("a\nh{d}\n", .{i}) ++ content[2..];
            step.* = content;
        }
        break :blk steps;
    };
    try testMergeEdits(.{ .name = "same gap at different depths", .base = "a\nb", .target = &(narrowing ++ [_][]const u8{"a\nX\n" ++ narrowing[30][2..]}), .source = &(narrowing ++ [_][]const u8{"a\nY\nZ\n" ++ narrowing[30][2..]}), .expected = &.{ .{ .text = "a" }, .{ .conflict = .{ null, "X", "Y\nZ" } }, .{ .text = narrowing[30][2..] } } });
    try testMergeEdits(.{ .name = "insertion inside a rewrite of a shared replacement", .target = &.{ "a\nU\nV\nd\ne", "a\nP\nQ\nd\ne", "a\nP\nX\nQ\nd\ne" }, .source = &.{ "a\nU\nV\nd\ne", "a\nU\nV\nd\nE" }, .expected = &.{.{ .text = "a\nP\nX\nQ\nd\nE" }} });
    try testMergeEdits(.{ .name = "insertion before a shared insertion", .base = "a\nb", .target = &.{ "a\nY\nb", "a\nX\nY\nb" }, .source = &.{ "a\nY\nb", "a\nY\nB" }, .expected = &.{.{ .text = "a\nX\nY\nB" }} });
    // the nested lines follow "a", so a conflict over "a" alone leaves them out
    const nested = narrowing ++ [_][]const u8{"a\nN1\nN2\n" ++ narrowing[30][2..]};
    try testMergeEdits(.{ .name = "replacement above nested lines", .base = "a\nb", .target = &(nested ++ [_][]const u8{"A\nN1\nN2\n" ++ narrowing[30][2..]}), .source = &(nested ++ [_][]const u8{"Q\nN1\nN2\n" ++ narrowing[30][2..]}), .expected = &.{ .{ .conflict = .{ "a", "A", "Q" } }, .{ .text = "N1\nN2\n" ++ narrowing[30][2..] } } });
    try testMergeEdits(.{ .name = "insertion into a gap widened by a deletion", .base = "a\nb\nc", .target = &.{ "a\nc", "a\nX1\nX2\nX3\nc" }, .source = &.{"a\nY1\nY2\nb\nc"}, .expected = &.{ .{ .text = "a" }, .{ .conflict = .{ "b", "X1\nX2\nX3", "Y1\nY2\nb" } }, .{ .text = "c" } } });
    try testMergeEdits(.{ .name = "insertion after deleting a shared insertion", .base = "a\nb", .target = &.{"a\nX\nb"}, .source = &.{ "a\nX\nb", "a\nb", "a\nY\nb" }, .expected = &.{.{ .text = "a\nY\nb" }} });
    try testMergeEdits(.{ .name = "insertion straddling the start of a deletion", .base = "a\nb\nc\nd", .target = &.{ "a\nc\nd", "a\nX1\nX2\nX3\nc\nd" }, .source = &.{"a\nd"}, .expected = &.{ .{ .text = "a" }, .{ .conflict = .{ "b\nc", "X1\nX2\nX3\nc", null } }, .{ .text = "d" } } });
    try testMergeEdits(.{ .name = "overlapping deletions", .target = &.{"a\nd\ne"}, .source = &.{"a\nb\ne"}, .expected = &.{.{ .text = "a\ne" }} });
    try testMergeEdits(.{ .name = "delete and replace", .target = &.{"a\nc\nd\ne"}, .source = &.{"a\nB\nc\nd\ne"}, .expected = &.{ .{ .text = "a" }, .{ .conflict = .{ "b", null, "B" } }, .{ .text = "c\nd\ne" } } });
    try testMergeEdits(.{ .name = "insert inside deletion", .target = &.{"a\ne"}, .source = &.{"a\nb\nX\nc\nd\ne"}, .expected = &.{ .{ .text = "a" }, .{ .conflict = .{ "b\nc\nd", null, "b\nX\nc\nd" } }, .{ .text = "e" } } });
    try testMergeEdits(.{ .name = "replace insertion inside deletion", .target = &.{"a\ne"}, .source = &.{ "a\nb\nX\nc\nd\ne", "a\nb\nY\nc\nd\ne" }, .expected = &.{ .{ .text = "a" }, .{ .conflict = .{ "b\nc\nd", null, "b\nY\nc\nd" } }, .{ .text = "e" } } });
    try testMergeEdits(.{ .name = "insert at deletion boundaries", .target = &.{"a\ne"}, .source = &.{"a\nX\nb\nc\nd\nY\ne"}, .expected = &.{.{ .text = "a\nX\nY\ne" }} });
    try testMergeEdits(.{ .name = "same gap after deletion", .max_position_depth = 3, .target = &.{ "a\ne", "a\nX\ne", "a\ne", "a\nX\ne" }, .source = &.{ "a\ne", "a\nX\ne", "a\ne", "a\nY\ne" }, .expected = &.{ .{ .text = "a" }, .{ .conflict = .{ "b\nc\nd", "X", "Y" } }, .{ .text = "e" } } });
    try testMergeEdits(.{ .name = "same gap in nested replacement", .target = &.{ "a\nu\nv\nd\ne", "a\nx\ny\nv\nd\ne", "a\nx\nw\ny\nv\nd\ne" }, .source = &.{ "a\nu\nv\nd\ne", "a\nx\ny\nv\nd\ne", "a\nx\nz\ny\nv\nd\ne" }, .expected = &.{ .{ .text = "a\nx" }, .{ .conflict = .{ null, "w", "z" } }, .{ .text = "y\nv\nd\ne" } } });
    try testMergeEdits(.{ .name = "later replacement", .target = &.{ "a\nB\nc\nd\ne", "a\nBB\nc\nd\ne" }, .source = &.{"a\nc\nd\ne"}, .expected = &.{ .{ .text = "a" }, .{ .conflict = .{ "b", "BB", null } }, .{ .text = "c\nd\ne" } } });
    try testMergeEdits(.{ .name = "multiple regions", .target = &.{"a\nc\ne"}, .source = &.{"a\nB\nc\nD\ne"}, .expected = &.{ .{ .text = "a" }, .{ .conflict = .{ "b", null, "B" } }, .{ .text = "c" }, .{ .conflict = .{ "d", null, "D" } }, .{ .text = "e" } } });
    try testMergeEdits(.{ .name = "whole file deletion", .base = "b", .target = &.{""}, .source = &.{"B"}, .expected = &.{.{ .conflict = .{ "b", "", "B" } }} });
    try testMergeEdits(.{ .name = "trailing newline", .base = "a\nb\nc\n", .target = &.{"a\nc\n"}, .source = &.{"a\nB\nc\n"}, .expected = &.{ .{ .text = "a" }, .{ .conflict = .{ "b", null, "B" } }, .{ .text = "c\n" } } });
    try testMergeEdits(.{ .name = "missing cherry-pick dependency", .pick = true, .target = &.{"a\nb\nc\nd\nE"}, .source = &.{ "a\nb\nX\nc\nd\ne", "a\nb\nY\nc\nd\ne" }, .expected = &.{ .{ .text = "a\nb" }, .{ .conflict = .{ "X", null, "Y" } }, .{ .text = "c\nd\nE" } } });
    try testMergeEdits(.{ .name = "several competing edits", .target = &.{ "a\nB\nc\nd\ne", "a\nBB\nc\nd\ne" }, .source = &.{ "a\nC\nc\nd\ne", "a\nCC\nc\nd\ne", "a\nCCC\nc\nd\ne" }, .expected = &.{ .{ .text = "a" }, .{ .conflict = .{ "b", "BB", "CCC" } }, .{ .text = "c\nd\ne" } } });
}

test "merge after sync" {
    try testMergeAfterSync(.diff3, false);
    try testMergeAfterSync(.diff3, true);
    try testMergeAfterSync(.patch, false);
    try testMergeAfterSync(.patch, true);
}

// the source branch merged the target's history, then the target advanced.
// the merge base sits on the target's first-parent chain but not the source's,
// so the source's first-parent patches describe content the base already has.
// an orphan source has no common first-parent ancestor with the base at all.
fn testMergeAfterSync(algo: mrg.MergeAlgorithm, orphan: bool) !void {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    const opts: rp.RepoOpts(.xit) = .{ .is_test = true };
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const temp_path = try temp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(temp_path);
    const work_path = try std.Io.Dir.path.join(allocator, &.{ temp_path, "repo" });
    defer allocator.free(work_path);
    var repo = try rp.Repo(.xit, opts).init(io, allocator, .{ .path = work_path });
    defer repo.deinit(io, allocator);

    try addFile(.xit, opts, &repo, io, allocator, "f", "a\nb\nc\nd\ne");
    const root_oid = try repo.commit(io, allocator, .{ .message = "root", .timestamp = 1 });
    // the deletion changes the gap that the target's insertion lands in
    try addFile(.xit, opts, &repo, io, allocator, "f", "a\nb\nd\ne");
    const source_oid = try repo.commit(io, allocator, .{ .message = "source", .parent_oids = if (orphan) &.{} else &.{root_oid}, .timestamp = 2 });
    try addFile(.xit, opts, &repo, io, allocator, "f", "a\nb\nX\nc\nd\ne");
    const target_oid = try repo.commit(io, allocator, .{ .message = "target", .parent_oids = &.{root_oid}, .timestamp = 3 });
    try addFile(.xit, opts, &repo, io, allocator, "f", "a\nb\nX\nd\ne");
    _ = try repo.commit(io, allocator, .{ .message = "sync", .parent_oids = &.{ source_oid, target_oid }, .timestamp = 4 });
    try repo.addBranch(io, .{ .name = "source" });
    try addFile(.xit, opts, &repo, io, allocator, "f", "a\nb\nX\nc\nd\nE");
    _ = try repo.commit(io, allocator, .{ .message = "target again", .parent_oids = &.{target_oid}, .timestamp = 5 });
    try repo.patchAll(io, allocator, null);

    var switched = try repo.switchDir(io, allocator, .{ .target = .{ .ref = .{ .kind = .head, .name = "master" } } });
    defer switched.deinit();
    var merge = try repo.merge(io, allocator, .{ .kind = .full, .action = .{ .new = .{ .algo = algo, .source = &.{.{ .ref = .{ .kind = .head, .name = "source" } }} } } }, null);
    defer merge.deinit();
    try std.testing.expect(merge.result == .success);
    const content = try repo.core.work_dir.readFileAlloc(io, "f", allocator, .limited(4096));
    defer allocator.free(content);
    try std.testing.expectEqualStrings("a\nb\nX\nd\nE", content);
}

test "merge after a move" {
    try testMergeAfterMove(.diff3);
    try testMergeAfterMove(.patch);
}

// the source deletes b.txt, then moves a.txt there, so b.txt's entry continues
// a.txt's history. the target edits the original b.txt. the edits share no
// history, so the patch merge must fall back to diff3.
fn testMergeAfterMove(algo: mrg.MergeAlgorithm) !void {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    const opts: rp.RepoOpts(.xit) = .{ .is_test = true };
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const temp_path = try temp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(temp_path);
    const work_path = try std.Io.Dir.path.join(allocator, &.{ temp_path, "repo" });
    defer allocator.free(work_path);
    var repo = try rp.Repo(.xit, opts).init(io, allocator, .{ .path = work_path });
    defer repo.deinit(io, allocator);

    try addFile(.xit, opts, &repo, io, allocator, "a.txt", "1\n2\n3\n4");
    try addFile(.xit, opts, &repo, io, allocator, "b.txt", "1\n2\n3");
    const root_oid = try repo.commit(io, allocator, .{ .message = "root", .timestamp = 1 });
    try repo.remove(io, allocator, &.{"b.txt"}, .{});
    const deleted_oid = try repo.commit(io, allocator, .{ .message = "delete b", .parent_oids = &.{root_oid}, .timestamp = 2 });
    try repo.remove(io, allocator, &.{"a.txt"}, .{});
    try addFile(.xit, opts, &repo, io, allocator, "b.txt", "1\n2\n3\n4");
    _ = try repo.commit(io, allocator, .{ .message = "move a to b", .parent_oids = &.{deleted_oid}, .timestamp = 3 });
    try repo.addBranch(io, .{ .name = "source" });
    try addFile(.xit, opts, &repo, io, allocator, "a.txt", "1\n2\n3\n4");
    try addFile(.xit, opts, &repo, io, allocator, "b.txt", "ONE\n2\n3");
    _ = try repo.commit(io, allocator, .{ .message = "target", .parent_oids = &.{root_oid}, .timestamp = 4 });
    try repo.patchAll(io, allocator, null);

    var switched = try repo.switchDir(io, allocator, .{ .target = .{ .ref = .{ .kind = .head, .name = "master" } } });
    defer switched.deinit();
    var merge = try repo.merge(io, allocator, .{ .kind = .full, .action = .{ .new = .{ .algo = algo, .source = &.{.{ .ref = .{ .kind = .head, .name = "source" } }} } } }, null);
    defer merge.deinit();
    try std.testing.expect(merge.result == .success);
    const content = try repo.core.work_dir.readFileAlloc(io, "b.txt", allocator, .limited(4096));
    defer allocator.free(content);
    try std.testing.expectEqualStrings("ONE\n2\n3\n4", content);
}

test "merge at ref" {
    try testMergeAtRef(.git, .{ .is_test = true }, false, .diff3);
    try testMergeAtRef(.xit, .{ .is_test = true }, false, .diff3);
    try testMergeAtRef(.git, .{ .is_test = true }, true, .diff3);
    try testMergeAtRef(.xit, .{ .is_test = true }, true, .diff3);
    try testMergeAtRef(.xit, .{ .is_test = true }, false, .patch);
    try testMergeAtRef(.xit, .{ .is_test = true }, true, .patch);
}

fn testMergeAtRef(comptime repo_kind: rp.RepoKind, comptime repo_opts: rp.RepoOpts(repo_kind), bare: bool, algo: mrg.MergeAlgorithm) !void {
    const io = std.testing.io;
    const allocator = std.testing.allocator;

    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const temp_path = try temp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(temp_path);

    const work_path = try std.Io.Dir.path.join(allocator, &.{ temp_path, "repo" });
    defer allocator.free(work_path);

    var repo = try rp.Repo(repo_kind, repo_opts).init(io, allocator, .{ .path = work_path });
    defer repo.deinit(io, allocator);

    try addFile(repo_kind, repo_opts, &repo, io, allocator, "base.txt", "base");
    try addFile(repo_kind, repo_opts, &repo, io, allocator, "shared/keep.txt", "keep");
    const removed_paths = [_][]const u8{ "removed.txt", "shared/removed.txt", "empty/nested/removed.txt" };
    for (removed_paths) |path| try addFile(repo_kind, repo_opts, &repo, io, allocator, path, "remove");
    const base_oid = try repo.commit(io, allocator, .{ .message = "base" });
    try repo.addBranch(io, .{ .name = "target" });
    try repo.addBranch(io, .{ .name = "source" });

    {
        var switch_result = try repo.switchDir(io, allocator, .{ .target = .{ .ref = .{ .kind = .head, .name = "target" } } });
        defer switch_result.deinit();
    }
    try addFile(repo_kind, repo_opts, &repo, io, allocator, "target.txt", "target");
    _ = try repo.commit(io, allocator, .{ .message = "target" });

    {
        var switch_result = try repo.switchDir(io, allocator, .{ .target = .{ .ref = .{ .kind = .head, .name = "source" } } });
        defer switch_result.deinit();
    }
    try repo.remove(io, allocator, &removed_paths, .{});
    try addFile(repo_kind, repo_opts, &repo, io, allocator, "source.txt", "source");
    _ = try repo.commit(io, allocator, .{ .message = "source" });

    {
        var switch_result = try repo.switchDir(io, allocator, .{ .target = .{ .ref = .{ .kind = .head, .name = "master" } } });
        defer switch_result.deinit();
    }
    try addFile(repo_kind, repo_opts, &repo, io, allocator, "current.txt", "current");

    if (bare) try repo.addConfig(io, allocator, .{ .name = "core.bare", .value = "true" });

    {
        var merge = try repo.mergeAtRef(io, allocator, .{
            .kind = .full,
            .action = .{ .new = .{
                .source = &.{.{ .ref = .{ .kind = .head, .name = "source" } }},
                .algo = algo,
            } },
        }, .{ .kind = .head, .name = "target" }, null);
        defer merge.deinit();
        try std.testing.expect(.success == merge.result);
    }

    // deletions remove stale children and empty directories from the merged tree
    {
        const target_oid = try repo.readRef(io, .{ .kind = .head, .name = "target" }) orelse return error.RefNotFound;
        var moment = try repo.core.latestMoment();
        const state = rp.Repo(repo_kind, repo_opts).State(.read_only){ .core = &repo.core, .extra = .{ .moment = &moment } };
        var root = try tr.TreeDir(repo_kind, repo_opts).init(state, io, allocator, &target_oid, "");
        defer root.deinit();
        try std.testing.expectEqual(4, root.entries.count());
        try std.testing.expect(!root.entries.contains("removed.txt") and !root.entries.contains("empty"));
        var shared = try tr.TreeDir(repo_kind, repo_opts).init(state, io, allocator, &target_oid, "shared");
        defer shared.deinit();
        try std.testing.expectEqual(1, shared.entries.count());
        try std.testing.expect(shared.entries.contains("keep.txt"));
    }

    const head_oid = try repo.readRef(io, .{ .kind = .none, .name = "HEAD" }) orelse return error.RefNotFound;
    try std.testing.expectEqualStrings(&base_oid, &head_oid);
    const current_content = try repo.core.work_dir.readFileAlloc(io, "current.txt", allocator, .limited(1024));
    defer allocator.free(current_content);
    try std.testing.expectEqualStrings("current", current_content);
    try std.testing.expectError(error.FileNotFound, repo.core.work_dir.openFile(io, "target.txt", .{ .mode = .read_only }));
    try std.testing.expectError(error.FileNotFound, repo.core.work_dir.openFile(io, "source.txt", .{ .mode = .read_only }));

    if (bare) try repo.addConfig(io, allocator, .{ .name = "core.bare", .value = "false" });
    _ = try repo.commit(io, allocator, .{ .message = "current" });

    {
        var switch_result = try repo.switchDir(io, allocator, .{ .target = .{ .ref = .{ .kind = .head, .name = "target" } } });
        defer switch_result.deinit();
    }
    for ([_]struct { path: []const u8, content: []const u8 }{
        .{ .path = "base.txt", .content = "base" },
        .{ .path = "target.txt", .content = "target" },
        .{ .path = "source.txt", .content = "source" },
    }) |expected| {
        const content = try repo.core.work_dir.readFileAlloc(io, expected.path, allocator, .limited(1024));
        defer allocator.free(content);
        try std.testing.expectEqualStrings(expected.content, content);
    }
    try std.testing.expectError(error.FileNotFound, repo.core.work_dir.openFile(io, "current.txt", .{ .mode = .read_only }));

    {
        var switch_result = try repo.switchDir(io, allocator, .{ .target = .{ .ref = .{ .kind = .head, .name = "master" } } });
        defer switch_result.deinit();
    }
    try std.testing.expectError(error.FileNotFound, repo.core.work_dir.openFile(io, "target.txt", .{ .mode = .read_only }));
    try std.testing.expectError(error.FileNotFound, repo.core.work_dir.openFile(io, "source.txt", .{ .mode = .read_only }));
    const restored_current_content = try repo.core.work_dir.readFileAlloc(io, "current.txt", allocator, .limited(1024));
    defer allocator.free(restored_current_content);
    try std.testing.expectEqualStrings("current", restored_current_content);
}

fn testMerge(comptime repo_kind: rp.RepoKind, comptime repo_opts: rp.RepoOpts(repo_kind)) !void {
    const io = std.testing.io;
    const allocator = std.testing.allocator;

    // create the temp dir
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const temp_path = try temp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(temp_path);

    const work_path = try std.Io.Dir.path.join(allocator, &.{ temp_path, "repo" });
    defer allocator.free(work_path);

    {
        var repo = try rp.Repo(repo_kind, repo_opts).init(io, allocator, .{ .path = work_path });
        defer repo.deinit(io, allocator);
    }

    var repo = try rp.Repo(repo_kind, repo_opts).open(io, allocator, .{ .path = work_path });
    defer repo.deinit(io, allocator);

    // A --- B --- C --------- J --- K [master]
    //        \               /
    //         \             /
    //          D --- E --- F [foo]
    //           \
    //            \
    //             G --- H [bar]

    try addFile(repo_kind, repo_opts, &repo, io, allocator, "master.md", "a");
    const commit_a = try repo.commit(io, allocator, .{ .message = "a" });
    try addFile(repo_kind, repo_opts, &repo, io, allocator, "master.md", "b");
    const commit_b = try repo.commit(io, allocator, .{ .message = "b" });
    try repo.addBranch(io, .{ .name = "foo" });
    {
        var result = try repo.switchDir(io, allocator, .{ .target = .{ .ref = .{ .kind = .head, .name = "foo" } } });
        defer result.deinit();
    }
    try addFile(repo_kind, repo_opts, &repo, io, allocator, "foo.md", "d");
    const commit_d = try repo.commit(io, allocator, .{ .message = "d" });
    try repo.addBranch(io, .{ .name = "bar" });
    {
        var result = try repo.switchDir(io, allocator, .{ .target = .{ .ref = .{ .kind = .head, .name = "bar" } } });
        defer result.deinit();
    }
    try addFile(repo_kind, repo_opts, &repo, io, allocator, "bar.md", "g");
    _ = try repo.commit(io, allocator, .{ .message = "g" });
    try addFile(repo_kind, repo_opts, &repo, io, allocator, "bar.md", "h");
    const commit_h = try repo.commit(io, allocator, .{ .message = "h" });
    {
        var result = try repo.switchDir(io, allocator, .{ .target = .{ .ref = .{ .kind = .head, .name = "master" } } });
        defer result.deinit();
    }
    try addFile(repo_kind, repo_opts, &repo, io, allocator, "master.md", "c");
    const commit_c = try repo.commit(io, allocator, .{ .message = "c" });
    {
        var result = try repo.switchDir(io, allocator, .{ .target = .{ .ref = .{ .kind = .head, .name = "foo" } } });
        defer result.deinit();
    }
    try addFile(repo_kind, repo_opts, &repo, io, allocator, "foo.md", "e");
    _ = try repo.commit(io, allocator, .{ .message = "e" });
    try addFile(repo_kind, repo_opts, &repo, io, allocator, "foo.md", "f");
    _ = try repo.commit(io, allocator, .{ .message = "f" });
    {
        var result = try repo.switchDir(io, allocator, .{ .target = .{ .ref = .{ .kind = .head, .name = "master" } } });
        defer result.deinit();
    }
    const commit_j = blk: {
        var merge = try repo.merge(io, allocator, .{ .kind = .full, .action = .{ .new = .{ .source = &.{.{ .ref = .{ .kind = .head, .name = "foo" } }} } } }, null);
        defer merge.deinit();
        try std.testing.expect(.success == merge.result);
        break :blk merge.result.success.oid;
    };
    try addFile(repo_kind, repo_opts, &repo, io, allocator, "master.md", "k");
    const commit_k = try repo.commit(io, allocator, .{ .message = "k" });

    if (repo_kind == .xit) {
        try repo.patchAll(io, allocator, null);
        try std.testing.expectEqual(4, (try repo.commitStats(io, allocator, .{ .oid = &commit_j })).?.first_parent_depth);
        try std.testing.expectEqual(5, (try repo.commitStats(io, allocator, .{ .oid = &commit_k })).?.first_parent_depth);
    }

    // first-parent logs skip the merged branch.
    {
        const expected_oids = [_][hash.hexLen(repo_opts.hash)]u8{ commit_k, commit_j, commit_c, commit_b, commit_a };
        var commit_iter = try repo.log(io, allocator, .{ .start_oids = &.{commit_k}, .first_parent = true });
        defer commit_iter.deinit();
        for (expected_oids) |expected_oid| {
            const commit_object = (try commit_iter.next(allocator)) orelse return error.ExpectedObject;
            defer commit_object.deinit();
            try std.testing.expectEqual(expected_oid, commit_object.oid);
        }
        try std.testing.expectEqual(null, try commit_iter.next(allocator));
    }

    var moment = try repo.core.latestMoment();
    const state = rp.Repo(repo_kind, repo_opts).State(.read_only){ .core = &repo.core, .extra = .{ .moment = &moment } };

    // there are multiple common ancestors, b and d,
    // but d is the best one because it is a descendent of b
    const ancestor_k_h = try mrg.commonAncestor(repo_kind, repo_opts, state, io, allocator, &commit_k, &commit_h);
    try std.testing.expectEqualStrings(&commit_d, &ancestor_k_h);

    // if one commit is an ancestor of the other, it is the best common ancestor
    const ancestor_k_j = try mrg.commonAncestor(repo_kind, repo_opts, state, io, allocator, &commit_k, &commit_j);
    try std.testing.expectEqualStrings(&commit_j, &ancestor_k_j);

    // if we try merging foo again, it does nothing
    {
        var merge = try repo.merge(io, allocator, .{ .kind = .full, .action = .{ .new = .{ .source = &.{.{ .ref = .{ .kind = .head, .name = "foo" } }} } } }, null);
        defer merge.deinit();
        try std.testing.expect(.nothing == merge.result);
    }

    // if we try merging master into foo, it fast forwards
    {
        var switch_result = try repo.switchDir(io, allocator, .{ .target = .{ .ref = .{ .kind = .head, .name = "foo" } } });
        defer switch_result.deinit();
        var merge = try repo.merge(io, allocator, .{ .kind = .full, .action = .{ .new = .{ .source = &.{.{ .ref = .{ .kind = .head, .name = "master" } }} } } }, null);
        defer merge.deinit();
        try std.testing.expect(.fast_forward == merge.result);

        const head_oid = try rf.readHeadRecur(repo_kind, repo_opts, state, io);
        try std.testing.expectEqual(commit_k, head_oid);

        // make sure file from commit k exists
        const master_md_content = try repo.core.work_dir.readFileAlloc(io, "master.md", allocator, .limited(1024));
        defer allocator.free(master_md_content);
        try std.testing.expectEqualStrings("k", master_md_content);
    }

    // copy all objects to a new repo.
    // this will fail if we are not correctly resetting tx_start
    // in `writeAndApplyPatches`, because we'll end up mutating
    // the snapshot of the base commit due to the fact that it has
    // more than one child commits. if that explanation doesn't
    // make sense to you, you're not alone...my future self won't
    // know what it means either probably.
    {
        var obj_iter = try obj.ObjectIterator(repo_kind, repo_opts).init(state, io, allocator, .{ .kind = .all });
        defer obj_iter.deinit();
        try obj_iter.include(&commit_k);

        const dest_work_path = try std.Io.Dir.path.join(allocator, &.{ temp_path, "dest_repo" });
        defer allocator.free(dest_work_path);

        var dest_repo = try rp.Repo(repo_kind, repo_opts).init(io, allocator, .{ .path = dest_work_path });
        defer dest_repo.deinit(io, allocator);
        try dest_repo.copyObjects(repo_kind, repo_opts, &obj_iter, io, null);

        var dest_obj_iter = try dest_repo.log(io, allocator, .{ .start_oids = &.{commit_k} });
        defer dest_obj_iter.deinit();
        const dest_commit_k = (try dest_obj_iter.next(allocator)) orelse return error.ExpectedObject;
        defer dest_commit_k.deinit();

        if (repo_kind == .xit) {
            try std.testing.expectEqual(null, try dest_repo.commitStats(io, allocator, .{ .oid = &commit_k }));
            try dest_repo.resetAdd(io, .{ .oid = &commit_k });
            try dest_repo.patchAll(io, allocator, null);
            try std.testing.expectEqual(5, (try dest_repo.commitStats(io, allocator, .{ .oid = &commit_k })).?.first_parent_depth);
        }
    }
}

test "merge side branch" {
    try testMergeSideBranch(.git, .{ .is_test = true });
    try testMergeSideBranch(.xit, .{ .is_test = true });
}

fn testMergeSideBranch(comptime repo_kind: rp.RepoKind, comptime repo_opts: rp.RepoOpts(repo_kind)) !void {
    const io = std.testing.io;
    const allocator = std.testing.allocator;

    // create the temp dir
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const temp_path = try temp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(temp_path);

    const work_path = try std.Io.Dir.path.join(allocator, &.{ temp_path, "repo" });
    defer allocator.free(work_path);

    {
        var repo = try rp.Repo(repo_kind, repo_opts).init(io, allocator, .{ .path = work_path });
        defer repo.deinit(io, allocator);
    }

    var repo = try rp.Repo(repo_kind, repo_opts).open(io, allocator, .{ .path = work_path });
    defer repo.deinit(io, allocator);

    //           C <------ D [side]
    //          /           \
    //         /             \
    // A <--- B <---- E <---- F <---- G [master]
    //                 \
    //                  \
    //                   \
    //                    H <---- I <---- J [topic]

    try addFile(repo_kind, repo_opts, &repo, io, allocator, "master.md", "a");
    _ = try repo.commit(io, allocator, .{ .message = "a" });

    try addFile(repo_kind, repo_opts, &repo, io, allocator, "master.md", "b");
    _ = try repo.commit(io, allocator, .{ .message = "b" });

    try repo.addBranch(io, .{ .name = "side" });

    {
        var result = try repo.switchDir(io, allocator, .{ .target = .{ .ref = .{ .kind = .head, .name = "side" } } });
        defer result.deinit();
    }

    try addFile(repo_kind, repo_opts, &repo, io, allocator, "side.md", "c");
    _ = try repo.commit(io, allocator, .{ .message = "c" });

    try addFile(repo_kind, repo_opts, &repo, io, allocator, "side.md", "d");
    _ = try repo.commit(io, allocator, .{ .message = "d" });

    {
        var result = try repo.switchDir(io, allocator, .{ .target = .{ .ref = .{ .kind = .head, .name = "master" } } });
        defer result.deinit();
    }

    try addFile(repo_kind, repo_opts, &repo, io, allocator, "master.md", "e");
    const commit_e = try repo.commit(io, allocator, .{ .message = "e" });

    try repo.addBranch(io, .{ .name = "topic" });

    // commit f
    _ = blk: {
        var merge = try repo.merge(io, allocator, .{ .kind = .full, .action = .{ .new = .{ .source = &.{.{ .ref = .{ .kind = .head, .name = "side" } }} } } }, null);
        defer merge.deinit();
        try std.testing.expect(.success == merge.result);
        break :blk merge.result.success.oid;
    };

    try addFile(repo_kind, repo_opts, &repo, io, allocator, "master.md", "g");
    const commit_g = try repo.commit(io, allocator, .{ .message = "g" });

    {
        var result = try repo.switchDir(io, allocator, .{ .target = .{ .ref = .{ .kind = .head, .name = "topic" } } });
        defer result.deinit();
    }

    try addFile(repo_kind, repo_opts, &repo, io, allocator, "topic.md", "h");
    _ = try repo.commit(io, allocator, .{ .message = "h" });

    try addFile(repo_kind, repo_opts, &repo, io, allocator, "topic.md", "i");
    _ = try repo.commit(io, allocator, .{ .message = "i" });

    try addFile(repo_kind, repo_opts, &repo, io, allocator, "topic.md", "j");
    const commit_j = try repo.commit(io, allocator, .{ .message = "j" });

    var moment = try repo.core.latestMoment();
    const state = rp.Repo(repo_kind, repo_opts).State(.read_only){ .core = &repo.core, .extra = .{ .moment = &moment } };

    const ancestor_g_j = try mrg.commonAncestor(repo_kind, repo_opts, state, io, allocator, &commit_g, &commit_j);
    try std.testing.expectEqualStrings(&commit_e, &ancestor_g_j);
}

test "merge conflict" {
    // read and write objects in small increments to help uncover bugs

    // same file conflict
    try testMergeConflictSameFile(.git, .{ .read_size = 1, .is_test = true });
    try testMergeConflictSameFile(.xit, .{ .read_size = 1, .is_test = true });

    // same file conflict with an empty base
    try testMergeConflictSameFileEmptyBase(.git, .{ .read_size = 1, .is_test = true });
    try testMergeConflictSameFileEmptyBase(.xit, .{ .read_size = 1, .is_test = true });

    // same file conflict that is autoresolved
    try testMergeConflictSameFileAutoresolved(.git, .{ .read_size = 1, .is_test = true });
    try testMergeConflictSameFileAutoresolved(.xit, .{ .read_size = 1, .is_test = true });

    // same file conflict on neighboring lines that is autoresolved only with patch-based merging
    try testMergeConflictSameFileAutoresolvedNeighboringLines(.git, .{ .read_size = 1, .is_test = true });
    try testMergeConflictSameFileAutoresolvedNeighboringLines(.xit, .{ .read_size = 1, .is_test = true });

    // delete/modify conflict (target deletes, source modifies)
    try testMergeConflictModifyDelete(.git, .{ .read_size = 1, .is_test = true });
    try testMergeConflictModifyDelete(.xit, .{ .read_size = 1, .is_test = true });

    // delete/modify conflict (target deletes, source modifies)
    try testMergeConflictDeleteModify(.git, .{ .read_size = 1, .is_test = true });
    try testMergeConflictDeleteModify(.xit, .{ .read_size = 1, .is_test = true });

    // file/dir conflict (target has file, source has dir)
    try testMergeConflictFileDir(.git, .{ .read_size = 1, .is_test = true });
    try testMergeConflictFileDir(.xit, .{ .read_size = 1, .is_test = true });

    // dir/file conflict (target has dir, source has file)
    try testMergeConflictDirFile(.git, .{ .read_size = 1, .is_test = true });
    try testMergeConflictDirFile(.xit, .{ .read_size = 1, .is_test = true });
}

fn testMergeConflictSameFile(comptime repo_kind: rp.RepoKind, comptime repo_opts: rp.RepoOpts(repo_kind)) !void {
    const io = std.testing.io;
    const allocator = std.testing.allocator;

    // create the temp dir
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const temp_path = try temp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(temp_path);

    const work_path = try std.Io.Dir.path.join(allocator, &.{ temp_path, "repo" });
    defer allocator.free(work_path);

    {
        var repo = try rp.Repo(repo_kind, repo_opts).init(io, allocator, .{ .path = work_path });
        defer repo.deinit(io, allocator);
    }

    var repo = try rp.Repo(repo_kind, repo_opts).open(io, allocator, .{ .path = work_path });
    defer repo.deinit(io, allocator);

    // A --- B --- D [master]
    //  \         /
    //   \       /
    //    `---- C [foo]

    try addFile(repo_kind, repo_opts, &repo, io, allocator, "f.txt",
        \\a
        \\b
        \\c
    );
    _ = try repo.commit(io, allocator, .{ .message = "a" });
    try repo.addBranch(io, .{ .name = "foo" });
    try addFile(repo_kind, repo_opts, &repo, io, allocator, "f.txt",
        \\a
        \\x
        \\c
    );
    _ = try repo.commit(io, allocator, .{ .message = "b" });
    {
        var result = try repo.switchDir(io, allocator, .{ .target = .{ .ref = .{ .kind = .head, .name = "foo" } } });
        defer result.deinit();
    }
    try addFile(repo_kind, repo_opts, &repo, io, allocator, "f.txt",
        \\a
        \\y
        \\c
    );
    _ = try repo.commit(io, allocator, .{ .message = "c" });
    {
        var result = try repo.switchDir(io, allocator, .{ .target = .{ .ref = .{ .kind = .head, .name = "master" } } });
        defer result.deinit();
    }
    {
        var merge = try repo.merge(io, allocator, .{ .kind = .full, .action = .{ .new = .{ .source = &.{.{ .ref = .{ .kind = .head, .name = "foo" } }} } } }, null);
        defer merge.deinit();
        try std.testing.expect(.conflict == merge.result);

        // verify f.txt has conflict markers
        const f_txt_content = try repo.core.work_dir.readFileAlloc(io, "f.txt", allocator, .limited(1024));
        defer allocator.free(f_txt_content);
        const expected_f_txt_content = try allocator.print(
            \\a
            \\<<<<<<< target (master)
            \\x
            \\||||||| base ({s})
            \\b
            \\=======
            \\y
            \\>>>>>>> source (foo)
            \\c
        , .{merge.base_oid});
        defer allocator.free(expected_f_txt_content);
        try std.testing.expectEqualStrings(expected_f_txt_content, f_txt_content);
    }

    {
        var root = try ui.rootWidget(repo_kind, repo_opts, &repo, io, allocator, .status);
        defer root.deinit(allocator);

        const grid = try root.getGrid().?.toString(allocator);
        defer allocator.free(grid);

        var grid_without_tabs = grid;
        for (0..3) |_| {
            grid_without_tabs = grid_without_tabs[std.mem.findScalar(u8, grid_without_tabs, '\n').? + 1 ..];
        }

        try std.testing.expectEqualStrings(
            \\           ┌─────────────┐                                                       
            \\ added (0) │not added (1)│ not tracked (0)                                       
            \\           └─────────────┘                                                       
            \\   ┌─────┐          ┌───────────────────────────────────────────────────────────┐
            \\ ≠ │f.txt│          │                                                           │
            \\   └─────┘          │ diff --git a/f.txt b/f.txt                                │
            \\                    │ index 98d5083..c3736c3 100644                             │
            \\                    │ --- a/f.txt                                               │
            \\                    │ +++ b/f.txt                                               │
            \\                    │                                                           │
            \\                    │                                                           │
            \\                    │                                                           │
            \\                    │ @@ -1,3 +1,9 @@                                           │
            \\                    │   a                                                       │
            \\                    │ + <<<<<<< target (master)                                 │
            \\                    │   x                                                       │
            \\                    │ + ||||||| base (31791fdb2aea4e32bde323475a03cfec7ad51bf4) │
            \\                    │ + b                                                       │
            \\                    │ + =======                                                 │
            \\                    │ + y                                                       │
            \\                    │ + >>>>>>> source (foo)                                    │
            \\                    │   c                                                       │
            \\                    │                                                           │
            \\                    │                                                           │
            \\                    └───────────────────────────────────────────────────────────┘
        , grid_without_tabs);
    }

    // generate diff
    var status = try repo.status(io, allocator);
    defer status.deinit(allocator);
    var file_iter = try repo.filePairs(io, allocator, .{
        .work_dir = .{
            .conflict_diff_kind = .target,
            .status = &status,
        },
    });
    if (try file_iter.next()) |*line_iter_pair_ptr| {
        var line_iter_pair = line_iter_pair_ptr.*;
        defer line_iter_pair.deinit();
    } else {
        return error.DiffResultExpected;
    }

    // ensure merge cannot be run again while there are unresolved conflicts
    {
        // can't merge again with an unresolved merge
        {
            var result_or_err = repo.merge(io, allocator, .{ .kind = .full, .action = .{ .new = .{ .source = &.{.{ .ref = .{ .kind = .head, .name = "foo" } }} } } }, null);
            if (result_or_err) |*result| {
                defer result.deinit();
                return error.ExpectedMergeToNotFinish;
            } else |err| switch (err) {
                error.UnfinishedMergeInProgress => {},
                else => |e| return e,
            }
        }

        // can't continue merge with unresolved conflicts
        {
            var result_or_err = repo.merge(io, allocator, .{ .kind = .full, .action = .cont }, null);
            if (result_or_err) |*result| {
                defer result.deinit();
                return error.ExpectedMergeToNotFinish;
            } else |err| switch (err) {
                error.CannotContinueMergeWithUnresolvedConflicts => {},
                else => |e| return e,
            }
        }
    }

    // resolve conflict with changes from source branch
    try addFile(repo_kind, repo_opts, &repo, io, allocator, "f.txt",
        \\a
        \\y
        \\c
    );

    {
        var root = try ui.rootWidget(repo_kind, repo_opts, &repo, io, allocator, .status);
        defer root.deinit(allocator);

        const grid = try root.getGrid().?.toString(allocator);
        defer allocator.free(grid);

        var grid_without_tabs = grid;
        for (0..3) |_| {
            grid_without_tabs = grid_without_tabs[std.mem.findScalar(u8, grid_without_tabs, '\n').? + 1 ..];
        }

        try std.testing.expectEqualStrings(
            \\┌─────────┐                                                                     
            \\│added (1)│ not added (0)  not tracked (0)                                      
            \\└─────────┘                                                                     
            \\   ┌─────┐          ┌──────────────────────────────────────────────────────────┐
            \\ ± │f.txt│          │                                                          │
            \\   └─────┘          │ diff --git a/f.txt b/f.txt                               │
            \\                    │ index 98d5083..ae42890 100644                            │
            \\                    │ --- a/f.txt                                              │
            \\                    │ +++ b/f.txt                                              │
            \\                    │                                                          │
            \\                    │                                                          │
            \\                    │                                                          │
            \\                    │ @@ -1,3 +1,3 @@                                          │
            \\                    │   a                                                      │
            \\                    │ - x                                                      │
            \\                    │ + y                                                      │
            \\                    │   c                                                      │
            \\                    │                                                          │
            \\                    │                                                          │
            \\                    └──────────────────────────────────────────────────────────┘
        , grid_without_tabs);
    }

    // resolve conflict with changes from target branch
    try addFile(repo_kind, repo_opts, &repo, io, allocator, "f.txt",
        \\a
        \\x
        \\c
    );

    {
        var root = try ui.rootWidget(repo_kind, repo_opts, &repo, io, allocator, .status);
        defer root.deinit(allocator);

        const grid = try root.getGrid().?.toString(allocator);
        defer allocator.free(grid);

        var grid_without_tabs = grid;
        for (0..3) |_| {
            grid_without_tabs = grid_without_tabs[std.mem.findScalar(u8, grid_without_tabs, '\n').? + 1 ..];
        }

        try std.testing.expectEqualStrings(
            \\┌─────────┐                                                                     
            \\│added (1)│ not added (0)  not tracked (0)                                      
            \\└─────────┘                                                                     
            \\   ┌─────┐          ┌──────────────────────────────────────────────────────────┐
            \\ ≠ │f.txt│          │                                                          │
            \\   └─────┘          │ diff --git a/f.txt b/f.txt                               │
            \\                    │ index ae42890..98d5083 100644                            │
            \\                    │ --- a/f.txt                                              │
            \\                    │ +++ b/f.txt                                              │
            \\                    │                                                          │
            \\                    │                                                          │
            \\                    │                                                          │
            \\                    │ @@ -1,3 +1,3 @@                                          │
            \\                    │   a                                                      │
            \\                    │ - y                                                      │
            \\                    │ + x                                                      │
            \\                    │   c                                                      │
            \\                    │                                                          │
            \\                    │                                                          │
            \\                    └──────────────────────────────────────────────────────────┘
        , grid_without_tabs);
    }

    {
        var merge = try repo.merge(io, allocator, .{ .kind = .full, .action = .cont }, null);
        defer merge.deinit();
        try std.testing.expect(.success == merge.result);
    }

    // if we try merging foo again, it does nothing
    {
        var merge = try repo.merge(io, allocator, .{ .kind = .full, .action = .{ .new = .{ .source = &.{.{ .ref = .{ .kind = .head, .name = "foo" } }} } } }, null);
        defer merge.deinit();
        try std.testing.expect(.nothing == merge.result);
    }
}

fn testMergeConflictSameFileEmptyBase(comptime repo_kind: rp.RepoKind, comptime repo_opts: rp.RepoOpts(repo_kind)) !void {
    const io = std.testing.io;
    const allocator = std.testing.allocator;

    // create the temp dir
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const temp_path = try temp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(temp_path);

    const work_path = try std.Io.Dir.path.join(allocator, &.{ temp_path, "repo" });
    defer allocator.free(work_path);

    {
        var repo = try rp.Repo(repo_kind, repo_opts).init(io, allocator, .{ .path = work_path });
        defer repo.deinit(io, allocator);
    }

    var repo = try rp.Repo(repo_kind, repo_opts).open(io, allocator, .{ .path = work_path });
    defer repo.deinit(io, allocator);

    // A --- B --- D [master]
    //  \         /
    //   \       /
    //    `---- C [foo]

    // commit A (base commit) is empty
    _ = try repo.commit(io, allocator, .{ .message = "a", .allow_empty = true });

    // newlines are intentionally added to the end of the files this time,
    // to test that the merge code behaves correctly with end lines of zero length

    try repo.addBranch(io, .{ .name = "foo" });
    try addFile(repo_kind, repo_opts, &repo, io, allocator, "f.txt",
        \\a
        \\x
        \\c
        \\
    );
    _ = try repo.commit(io, allocator, .{ .message = "b" });
    {
        var result = try repo.switchDir(io, allocator, .{ .target = .{ .ref = .{ .kind = .head, .name = "foo" } } });
        defer result.deinit();
    }
    try addFile(repo_kind, repo_opts, &repo, io, allocator, "f.txt",
        \\a
        \\y
        \\c
        \\
    );
    _ = try repo.commit(io, allocator, .{ .message = "c" });
    {
        var result = try repo.switchDir(io, allocator, .{ .target = .{ .ref = .{ .kind = .head, .name = "master" } } });
        defer result.deinit();
    }
    {
        var merge = try repo.merge(io, allocator, .{ .kind = .full, .action = .{ .new = .{ .source = &.{.{ .ref = .{ .kind = .head, .name = "foo" } }} } } }, null);
        defer merge.deinit();
        try std.testing.expect(.conflict == merge.result);

        // verify f.txt has conflict markers
        const f_txt_content = try repo.core.work_dir.readFileAlloc(io, "f.txt", allocator, .limited(1024));
        defer allocator.free(f_txt_content);
        const expected_f_txt_content = try allocator.print(
            \\<<<<<<< target (master)
            \\a
            \\x
            \\c
            \\
            \\||||||| base ({s})
            \\=======
            \\a
            \\y
            \\c
            \\
            \\>>>>>>> source (foo)
        , .{merge.base_oid});
        defer allocator.free(expected_f_txt_content);
        try std.testing.expectEqualStrings(expected_f_txt_content, f_txt_content);
    }

    {
        var root = try ui.rootWidget(repo_kind, repo_opts, &repo, io, allocator, .status);
        defer root.deinit(allocator);

        const grid = try root.getGrid().?.toString(allocator);
        defer allocator.free(grid);

        var grid_without_tabs = grid;
        for (0..3) |_| {
            grid_without_tabs = grid_without_tabs[std.mem.findScalar(u8, grid_without_tabs, '\n').? + 1 ..];
        }

        try std.testing.expectEqualStrings(
            \\           ┌─────────────┐                                                       
            \\ added (0) │not added (1)│ not tracked (0)                                       
            \\           └─────────────┘                                                       
            \\   ┌─────┐          ┌───────────────────────────────────────────────────────────┐
            \\ ≠ │f.txt│          │                                                           │
            \\   └─────┘          │ diff --git a/f.txt b/f.txt                                │
            \\                    │ index f5aa8c1..c4f76dc 100644                             │
            \\                    │ --- a/f.txt                                               │
            \\                    │ +++ b/f.txt                                               │
            \\                    │                                                           │
            \\                    │                                                           │
            \\                    │                                                           │
            \\                    │ @@ -1,4 +1,12 @@                                          │
            \\                    │ + <<<<<<< target (master)                                 │
            \\                    │   a                                                       │
            \\                    │   x                                                       │
            \\                    │   c                                                       │
            \\                    │                                                           │
            \\                    │ + ||||||| base (7b0a80ff255e0024621edbbb4d75b2859e8601e9) │
            \\                    │ + =======                                                 │
            \\                    │ + a                                                       │
            \\                    │ + y                                                       │
            \\                    │ + c                                                       │
            \\                    │ +                                                         │
            \\                    │ + >>>>>>> source (foo)                                    │
            \\                    │                                                           │
            \\                    │                                                           │
            \\                    └───────────────────────────────────────────────────────────┘
        , grid_without_tabs);
    }

    // generate diff
    var status = try repo.status(io, allocator);
    defer status.deinit(allocator);
    var file_iter = try repo.filePairs(io, allocator, .{
        .work_dir = .{
            .conflict_diff_kind = .target,
            .status = &status,
        },
    });
    if (try file_iter.next()) |*line_iter_pair_ptr| {
        var line_iter_pair = line_iter_pair_ptr.*;
        defer line_iter_pair.deinit();
    } else {
        return error.DiffResultExpected;
    }

    // ensure merge cannot be run again while there are unresolved conflicts
    {
        // can't merge again with an unresolved merge
        {
            var result_or_err = repo.merge(io, allocator, .{ .kind = .full, .action = .{ .new = .{ .source = &.{.{ .ref = .{ .kind = .head, .name = "foo" } }} } } }, null);
            if (result_or_err) |*result| {
                defer result.deinit();
                return error.ExpectedMergeToNotFinish;
            } else |err| switch (err) {
                error.UnfinishedMergeInProgress => {},
                else => |e| return e,
            }
        }

        // can't continue merge with unresolved conflicts
        {
            var result_or_err = repo.merge(io, allocator, .{ .kind = .full, .action = .cont }, null);
            if (result_or_err) |*result| {
                defer result.deinit();
                return error.ExpectedMergeToNotFinish;
            } else |err| switch (err) {
                error.CannotContinueMergeWithUnresolvedConflicts => {},
                else => |e| return e,
            }
        }
    }

    // resolve conflict with changes from source branch
    try addFile(repo_kind, repo_opts, &repo, io, allocator, "f.txt",
        \\a
        \\y
        \\c
        \\
    );

    {
        var root = try ui.rootWidget(repo_kind, repo_opts, &repo, io, allocator, .status);
        defer root.deinit(allocator);

        const grid = try root.getGrid().?.toString(allocator);
        defer allocator.free(grid);

        var grid_without_tabs = grid;
        for (0..3) |_| {
            grid_without_tabs = grid_without_tabs[std.mem.findScalar(u8, grid_without_tabs, '\n').? + 1 ..];
        }

        try std.testing.expectEqualStrings(
            \\┌─────────┐                                                                     
            \\│added (1)│ not added (0)  not tracked (0)                                      
            \\└─────────┘                                                                     
            \\   ┌─────┐          ┌──────────────────────────────────────────────────────────┐
            \\ ± │f.txt│          │                                                          │
            \\   └─────┘          │ diff --git a/f.txt b/f.txt                               │
            \\                    │ index f5aa8c1..475bb7f 100644                            │
            \\                    │ --- a/f.txt                                              │
            \\                    │ +++ b/f.txt                                              │
            \\                    │                                                          │
            \\                    │                                                          │
            \\                    │                                                          │
            \\                    │ @@ -1,4 +1,4 @@                                          │
            \\                    │   a                                                      │
            \\                    │ - x                                                      │
            \\                    │ + y                                                      │
            \\                    │   c                                                      │
            \\                    │                                                          │
            \\                    │                                                          │
            \\                    │                                                          │
            \\                    └──────────────────────────────────────────────────────────┘
        , grid_without_tabs);
    }

    // resolve conflict with changes from target branch
    try addFile(repo_kind, repo_opts, &repo, io, allocator, "f.txt",
        \\a
        \\x
        \\c
        \\
    );

    {
        var root = try ui.rootWidget(repo_kind, repo_opts, &repo, io, allocator, .status);
        defer root.deinit(allocator);

        const grid = try root.getGrid().?.toString(allocator);
        defer allocator.free(grid);

        var grid_without_tabs = grid;
        for (0..3) |_| {
            grid_without_tabs = grid_without_tabs[std.mem.findScalar(u8, grid_without_tabs, '\n').? + 1 ..];
        }

        try std.testing.expectEqualStrings(
            \\┌─────────┐                                                                     
            \\│added (1)│ not added (0)  not tracked (0)                                      
            \\└─────────┘                                                                     
            \\   ┌─────┐          ┌──────────────────────────────────────────────────────────┐
            \\ ≠ │f.txt│          │                                                          │
            \\   └─────┘          │ diff --git a/f.txt b/f.txt                               │
            \\                    │ index 475bb7f..f5aa8c1 100644                            │
            \\                    │ --- a/f.txt                                              │
            \\                    │ +++ b/f.txt                                              │
            \\                    │                                                          │
            \\                    │                                                          │
            \\                    │                                                          │
            \\                    │ @@ -1,4 +1,4 @@                                          │
            \\                    │   a                                                      │
            \\                    │ - y                                                      │
            \\                    │ + x                                                      │
            \\                    │   c                                                      │
            \\                    │                                                          │
            \\                    │                                                          │
            \\                    │                                                          │
            \\                    └──────────────────────────────────────────────────────────┘
        , grid_without_tabs);
    }

    {
        var merge = try repo.merge(io, allocator, .{ .kind = .full, .action = .cont }, null);
        defer merge.deinit();
        try std.testing.expect(.success == merge.result);
    }

    // if we try merging foo again, it does nothing
    {
        var merge = try repo.merge(io, allocator, .{ .kind = .full, .action = .{ .new = .{ .source = &.{.{ .ref = .{ .kind = .head, .name = "foo" } }} } } }, null);
        defer merge.deinit();
        try std.testing.expect(.nothing == merge.result);
    }
}

fn testMergeConflictSameFileAutoresolved(comptime repo_kind: rp.RepoKind, comptime repo_opts: rp.RepoOpts(repo_kind)) !void {
    const io = std.testing.io;
    const allocator = std.testing.allocator;

    // create the temp dir
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const temp_path = try temp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(temp_path);

    const work_path = try std.Io.Dir.path.join(allocator, &.{ temp_path, "repo" });
    defer allocator.free(work_path);

    {
        var repo = try rp.Repo(repo_kind, repo_opts).init(io, allocator, .{ .path = work_path });
        defer repo.deinit(io, allocator);
    }

    var repo = try rp.Repo(repo_kind, repo_opts).open(io, allocator, .{ .path = work_path });
    defer repo.deinit(io, allocator);

    // A --- B --- D [master]
    //  \         /
    //   \       /
    //    `---- C [foo]

    try addFile(repo_kind, repo_opts, &repo, io, allocator, "f.txt",
        \\a
        \\b
        \\c
    );
    _ = try repo.commit(io, allocator, .{ .message = "a" });
    try repo.addBranch(io, .{ .name = "foo" });
    try addFile(repo_kind, repo_opts, &repo, io, allocator, "f.txt",
        \\x
        \\b
        \\c
    );
    _ = try repo.commit(io, allocator, .{ .message = "b" });
    {
        var result = try repo.switchDir(io, allocator, .{ .target = .{ .ref = .{ .kind = .head, .name = "foo" } } });
        defer result.deinit();
    }
    try addFile(repo_kind, repo_opts, &repo, io, allocator, "f.txt",
        \\a
        \\b
        \\y
    );
    _ = try repo.commit(io, allocator, .{ .message = "c" });
    {
        var result = try repo.switchDir(io, allocator, .{ .target = .{ .ref = .{ .kind = .head, .name = "master" } } });
        defer result.deinit();
    }
    {
        var merge = try repo.merge(io, allocator, .{ .kind = .full, .action = .{ .new = .{ .source = &.{.{ .ref = .{ .kind = .head, .name = "foo" } }} } } }, null);
        defer merge.deinit();
        try std.testing.expect(.success == merge.result);

        // verify f.txt has been autoresolved
        const f_txt_content = try repo.core.work_dir.readFileAlloc(io, "f.txt", allocator, .limited(1024));
        defer allocator.free(f_txt_content);
        try std.testing.expectEqualStrings(
            \\x
            \\b
            \\y
        ,
            f_txt_content,
        );
    }

    // generate diff
    var status = try repo.status(io, allocator);
    defer status.deinit(allocator);
    var file_iter = try repo.filePairs(io, allocator, .{
        .work_dir = .{
            .conflict_diff_kind = .target,
            .status = &status,
        },
    });
    if (try file_iter.next()) |*line_iter_pair_ptr| {
        var line_iter_pair = line_iter_pair_ptr.*;
        defer line_iter_pair.deinit();
        return error.DiffResultNotExpected;
    }

    // if we try merging foo again, it does nothing
    {
        var merge = try repo.merge(io, allocator, .{ .kind = .full, .action = .{ .new = .{ .source = &.{.{ .ref = .{ .kind = .head, .name = "foo" } }} } } }, null);
        defer merge.deinit();
        try std.testing.expect(.nothing == merge.result);
    }
}

fn testMergeConflictSameFileAutoresolvedNeighboringLines(comptime repo_kind: rp.RepoKind, comptime repo_opts: rp.RepoOpts(repo_kind)) !void {
    const io = std.testing.io;
    const allocator = std.testing.allocator;

    // create the temp dir
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const temp_path = try temp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(temp_path);

    const work_path = try std.Io.Dir.path.join(allocator, &.{ temp_path, "repo" });
    defer allocator.free(work_path);

    {
        var repo = try rp.Repo(repo_kind, repo_opts).init(io, allocator, .{ .path = work_path });
        defer repo.deinit(io, allocator);
    }

    var repo = try rp.Repo(repo_kind, repo_opts).open(io, allocator, .{ .path = work_path });
    defer repo.deinit(io, allocator);

    // A --- B --- D [master]
    //  \         /
    //   \       /
    //    `---- C [foo]

    try addFile(repo_kind, repo_opts, &repo, io, allocator, "f.txt",
        \\a
        \\b
        \\c
        \\d
    );
    _ = try repo.commit(io, allocator, .{ .message = "a" });
    try repo.addBranch(io, .{ .name = "foo" });
    try addFile(repo_kind, repo_opts, &repo, io, allocator, "f.txt",
        \\a
        \\b
        \\e
        \\d
    );
    const commit_b = try repo.commit(io, allocator, .{ .message = "b" });
    {
        var result = try repo.switchDir(io, allocator, .{ .target = .{ .ref = .{ .kind = .head, .name = "foo" } } });
        defer result.deinit();
    }
    try addFile(repo_kind, repo_opts, &repo, io, allocator, "f.txt",
        \\a
        \\f
        \\c
        \\d
    );
    _ = try repo.commit(io, allocator, .{ .message = "c" });
    {
        var result = try repo.switchDir(io, allocator, .{ .target = .{ .ref = .{ .kind = .head, .name = "master" } } });
        defer result.deinit();
    }

    {
        var merge = try repo.merge(io, allocator, .{ .kind = .full, .action = .{ .new = .{ .source = &.{.{ .ref = .{ .kind = .head, .name = "foo" } }} } } }, null);
        defer merge.deinit();

        // the conflict is only autoresolved when patch-based merging is enabled
        switch (repo_kind) {
            .xit => {
                try std.testing.expect(.success == merge.result);

                // verify f.txt has been autoresolved
                const f_txt_content = try repo.core.work_dir.readFileAlloc(io, "f.txt", allocator, .limited(1024));
                defer allocator.free(f_txt_content);
                try std.testing.expectEqualStrings(
                    \\a
                    \\f
                    \\e
                    \\d
                ,
                    f_txt_content,
                );

                // generate diff
                var status = try repo.status(io, allocator);
                defer status.deinit(allocator);
                var file_iter = try repo.filePairs(io, allocator, .{
                    .work_dir = .{
                        .conflict_diff_kind = .target,
                        .status = &status,
                    },
                });
                if (try file_iter.next()) |*line_iter_pair_ptr| {
                    var line_iter_pair = line_iter_pair_ptr.*;
                    defer line_iter_pair.deinit();
                    return error.DiffResultNotExpected;
                }

                // if we try merging foo again, it does nothing
                {
                    var merge_again = try repo.merge(io, allocator, .{ .kind = .full, .action = .{ .new = .{ .source = &.{.{ .ref = .{ .kind = .head, .name = "foo" } }} } } }, null);
                    defer merge_again.deinit();
                    try std.testing.expect(.nothing == merge_again.result);
                }

                // undo merge
                var result = try repo.resetDir(io, allocator, .{ .target = .{ .oid = &commit_b }, .force = true });
                defer result.deinit();
            },
            .git => {
                try std.testing.expect(.conflict == merge.result);

                // abort merge
                var result = try repo.resetDir(io, allocator, .{ .target = null, .force = true });
                defer result.deinit();
            },
        }
    }

    // now try merging from the other direction

    {
        var result = try repo.switchDir(io, allocator, .{ .target = .{ .ref = .{ .kind = .head, .name = "foo" } } });
        defer result.deinit();
    }

    {
        var merge = try repo.merge(io, allocator, .{ .kind = .full, .action = .{ .new = .{ .source = &.{.{ .ref = .{ .kind = .head, .name = "master" } }} } } }, null);
        defer merge.deinit();

        // the conflict is only autoresolved when patch-based merging is enabled
        switch (repo_kind) {
            .xit => {
                try std.testing.expect(.success == merge.result);

                // verify f.txt has been autoresolved
                const f_txt_content = try repo.core.work_dir.readFileAlloc(io, "f.txt", allocator, .limited(1024));
                defer allocator.free(f_txt_content);
                try std.testing.expectEqualStrings(
                    \\a
                    \\f
                    \\e
                    \\d
                ,
                    f_txt_content,
                );

                // generate diff
                var status = try repo.status(io, allocator);
                defer status.deinit(allocator);
                var file_iter = try repo.filePairs(io, allocator, .{
                    .work_dir = .{
                        .conflict_diff_kind = .target,
                        .status = &status,
                    },
                });
                if (try file_iter.next()) |*line_iter_pair_ptr| {
                    var line_iter_pair = line_iter_pair_ptr.*;
                    defer line_iter_pair.deinit();
                    return error.DiffResultNotExpected;
                }

                // if we try merging foo again, it does nothing
                {
                    var merge_again = try repo.merge(io, allocator, .{ .kind = .full, .action = .{ .new = .{ .source = &.{.{ .ref = .{ .kind = .head, .name = "master" } }} } } }, null);
                    defer merge_again.deinit();
                    try std.testing.expect(.nothing == merge_again.result);
                }
            },
            .git => try std.testing.expect(.conflict == merge.result),
        }
    }
}

fn testMergeConflictModifyDelete(comptime repo_kind: rp.RepoKind, comptime repo_opts: rp.RepoOpts(repo_kind)) !void {
    const io = std.testing.io;
    const allocator = std.testing.allocator;

    // create the temp dir
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const temp_path = try temp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(temp_path);

    const work_path = try std.Io.Dir.path.join(allocator, &.{ temp_path, "repo" });
    defer allocator.free(work_path);

    {
        var repo = try rp.Repo(repo_kind, repo_opts).init(io, allocator, .{ .path = work_path });
        defer repo.deinit(io, allocator);
    }

    var repo = try rp.Repo(repo_kind, repo_opts).open(io, allocator, .{ .path = work_path });
    defer repo.deinit(io, allocator);

    // A --- B --- D [master]
    //  \         /
    //   \       /
    //    `---- C [foo]

    try addFile(repo_kind, repo_opts, &repo, io, allocator, "f.txt", "1");
    _ = try repo.commit(io, allocator, .{ .message = "a" });
    try repo.addBranch(io, .{ .name = "foo" });
    try addFile(repo_kind, repo_opts, &repo, io, allocator, "f.txt", "2");
    _ = try repo.commit(io, allocator, .{ .message = "b" });
    {
        var result = try repo.switchDir(io, allocator, .{ .target = .{ .ref = .{ .kind = .head, .name = "foo" } } });
        defer result.deinit();
    }
    try repo.remove(io, allocator, &.{"f.txt"}, .{});
    _ = try repo.commit(io, allocator, .{ .message = "c" });
    {
        var result = try repo.switchDir(io, allocator, .{ .target = .{ .ref = .{ .kind = .head, .name = "master" } } });
        defer result.deinit();
    }
    {
        var merge = try repo.merge(io, allocator, .{ .kind = .full, .action = .{ .new = .{ .source = &.{.{ .ref = .{ .kind = .head, .name = "foo" } }} } } }, null);
        defer merge.deinit();
        try std.testing.expect(.conflict == merge.result);
    }

    {
        var root = try ui.rootWidget(repo_kind, repo_opts, &repo, io, allocator, .status);
        defer root.deinit(allocator);

        const grid = try root.getGrid().?.toString(allocator);
        defer allocator.free(grid);

        var grid_without_tabs = grid;
        for (0..3) |_| {
            grid_without_tabs = grid_without_tabs[std.mem.findScalar(u8, grid_without_tabs, '\n').? + 1 ..];
        }

        try std.testing.expectEqualStrings(
            \\           ┌─────────────┐                                                      
            \\ added (0) │not added (1)│ not tracked (0)                                      
            \\           └─────────────┘                                                      
            \\   ┌─────┐          ┌──────────────────────────────────────────────────────────┐
            \\ ≠ │f.txt│          │                                                          │
            \\   └─────┘          │ diff --git a/f.txt b/f.txt                               │
            \\                    │                                                          │
            \\                    │                                                          │
            \\                    └──────────────────────────────────────────────────────────┘
        , grid_without_tabs);
    }

    // generate diff
    var status = try repo.status(io, allocator);
    defer status.deinit(allocator);
    var file_iter = try repo.filePairs(io, allocator, .{
        .work_dir = .{
            .conflict_diff_kind = .target,
            .status = &status,
        },
    });
    if (try file_iter.next()) |*line_iter_pair_ptr| {
        var line_iter_pair = line_iter_pair_ptr.*;
        defer line_iter_pair.deinit();
        try std.testing.expectEqualStrings("f.txt", line_iter_pair.path);
    } else {
        return error.DiffResultExpected;
    }

    // ensure merge cannot be run again while there are unresolved conflicts
    {
        // can't merge again with an unresolved merge
        {
            var result_or_err = repo.merge(io, allocator, .{ .kind = .full, .action = .{ .new = .{ .source = &.{.{ .ref = .{ .kind = .head, .name = "foo" } }} } } }, null);
            if (result_or_err) |*result| {
                defer result.deinit();
                return error.ExpectedMergeToNotFinish;
            } else |err| switch (err) {
                error.UnfinishedMergeInProgress => {},
                else => |e| return e,
            }
        }

        // can't continue merge with unresolved conflicts
        {
            var result_or_err = repo.merge(io, allocator, .{ .kind = .full, .action = .cont }, null);
            if (result_or_err) |*result| {
                defer result.deinit();
                return error.ExpectedMergeToNotFinish;
            } else |err| switch (err) {
                error.CannotContinueMergeWithUnresolvedConflicts => {},
                else => |e| return e,
            }
        }
    }

    // resolve conflict
    try repo.add(io, allocator, &.{"f.txt"});
    {
        var merge = try repo.merge(io, allocator, .{ .kind = .full, .action = .cont }, null);
        defer merge.deinit();
        try std.testing.expect(.success == merge.result);
    }

    // if we try merging foo again, it does nothing
    {
        var merge = try repo.merge(io, allocator, .{ .kind = .full, .action = .{ .new = .{ .source = &.{.{ .ref = .{ .kind = .head, .name = "foo" } }} } } }, null);
        defer merge.deinit();
        try std.testing.expect(.nothing == merge.result);
    }
}

fn testMergeConflictDeleteModify(comptime repo_kind: rp.RepoKind, comptime repo_opts: rp.RepoOpts(repo_kind)) !void {
    const io = std.testing.io;
    const allocator = std.testing.allocator;

    // create the temp dir
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const temp_path = try temp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(temp_path);

    const work_path = try std.Io.Dir.path.join(allocator, &.{ temp_path, "repo" });
    defer allocator.free(work_path);

    {
        var repo = try rp.Repo(repo_kind, repo_opts).init(io, allocator, .{ .path = work_path });
        defer repo.deinit(io, allocator);
    }

    var repo = try rp.Repo(repo_kind, repo_opts).open(io, allocator, .{ .path = work_path });
    defer repo.deinit(io, allocator);

    // A --- B --- D [master]
    //  \         /
    //   \       /
    //    `---- C [foo]

    try addFile(repo_kind, repo_opts, &repo, io, allocator, "f.txt", "1");
    _ = try repo.commit(io, allocator, .{ .message = "a" });
    try repo.addBranch(io, .{ .name = "foo" });
    try repo.remove(io, allocator, &.{"f.txt"}, .{});
    _ = try repo.commit(io, allocator, .{ .message = "b" });
    {
        var result = try repo.switchDir(io, allocator, .{ .target = .{ .ref = .{ .kind = .head, .name = "foo" } } });
        defer result.deinit();
    }
    try addFile(repo_kind, repo_opts, &repo, io, allocator, "f.txt", "2");
    _ = try repo.commit(io, allocator, .{ .message = "c" });
    {
        var result = try repo.switchDir(io, allocator, .{ .target = .{ .ref = .{ .kind = .head, .name = "master" } } });
        defer result.deinit();
    }
    {
        var merge = try repo.merge(io, allocator, .{ .kind = .full, .action = .{ .new = .{ .source = &.{.{ .ref = .{ .kind = .head, .name = "foo" } }} } } }, null);
        defer merge.deinit();
        try std.testing.expect(.conflict == merge.result);
    }

    {
        var root = try ui.rootWidget(repo_kind, repo_opts, &repo, io, allocator, .status);
        defer root.deinit(allocator);

        const grid = try root.getGrid().?.toString(allocator);
        defer allocator.free(grid);

        var grid_without_tabs = grid;
        for (0..3) |_| {
            grid_without_tabs = grid_without_tabs[std.mem.findScalar(u8, grid_without_tabs, '\n').? + 1 ..];
        }

        try std.testing.expectEqualStrings(
            \\           ┌─────────────┐                                                      
            \\ added (0) │not added (1)│ not tracked (0)                                      
            \\           └─────────────┘                                                      
            \\   ┌─────┐          ┌──────────────────────────────────────────────────────────┐
            \\ ≠ │f.txt│          │                                                          │
            \\   └─────┘          │ diff --git a/f.txt b/f.txt                               │
            \\                    │                                                          │
            \\                    │                                                          │
            \\                    └──────────────────────────────────────────────────────────┘
        , grid_without_tabs);
    }

    // generate diff
    var status = try repo.status(io, allocator);
    defer status.deinit(allocator);
    var file_iter = try repo.filePairs(io, allocator, .{
        .work_dir = .{
            .conflict_diff_kind = .target,
            .status = &status,
        },
    });
    if (try file_iter.next()) |*line_iter_pair_ptr| {
        var line_iter_pair = line_iter_pair_ptr.*;
        defer line_iter_pair.deinit();
        return error.DiffResultNotExpected;
    }

    // ensure merge cannot be run again while there are unresolved conflicts
    {
        // can't merge again with an unresolved merge
        {
            var result_or_err = repo.merge(io, allocator, .{ .kind = .full, .action = .{ .new = .{ .source = &.{.{ .ref = .{ .kind = .head, .name = "foo" } }} } } }, null);
            if (result_or_err) |*result| {
                defer result.deinit();
                return error.ExpectedMergeToNotFinish;
            } else |err| switch (err) {
                error.UnfinishedMergeInProgress => {},
                else => |e| return e,
            }
        }

        // can't continue merge with unresolved conflicts
        {
            var result_or_err = repo.merge(io, allocator, .{ .kind = .full, .action = .cont }, null);
            if (result_or_err) |*result| {
                defer result.deinit();
                return error.ExpectedMergeToNotFinish;
            } else |err| switch (err) {
                error.CannotContinueMergeWithUnresolvedConflicts => {},
                else => |e| return e,
            }
        }
    }

    // resolve conflict
    try repo.add(io, allocator, &.{"f.txt"});
    {
        var merge = try repo.merge(io, allocator, .{ .kind = .full, .action = .cont }, null);
        defer merge.deinit();
        try std.testing.expect(.success == merge.result);
    }

    // if we try merging foo again, it does nothing
    {
        var merge = try repo.merge(io, allocator, .{ .kind = .full, .action = .{ .new = .{ .source = &.{.{ .ref = .{ .kind = .head, .name = "foo" } }} } } }, null);
        defer merge.deinit();
        try std.testing.expect(.nothing == merge.result);
    }
}

fn testMergeConflictFileDir(comptime repo_kind: rp.RepoKind, comptime repo_opts: rp.RepoOpts(repo_kind)) !void {
    const io = std.testing.io;
    const allocator = std.testing.allocator;

    // create the temp dir
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const temp_path = try temp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(temp_path);

    const work_path = try std.Io.Dir.path.join(allocator, &.{ temp_path, "repo" });
    defer allocator.free(work_path);

    {
        var repo = try rp.Repo(repo_kind, repo_opts).init(io, allocator, .{ .path = work_path });
        defer repo.deinit(io, allocator);
    }

    var repo = try rp.Repo(repo_kind, repo_opts).open(io, allocator, .{ .path = work_path });
    defer repo.deinit(io, allocator);

    // A --- B --- D [master]
    //  \         /
    //   \       /
    //    `---- C [foo]

    try addFile(repo_kind, repo_opts, &repo, io, allocator, "hi.txt", "hi");
    _ = try repo.commit(io, allocator, .{ .message = "a" });
    try repo.addBranch(io, .{ .name = "foo" });
    try addFile(repo_kind, repo_opts, &repo, io, allocator, "f.txt", "hi");
    _ = try repo.commit(io, allocator, .{ .message = "b" });
    {
        var result = try repo.switchDir(io, allocator, .{ .target = .{ .ref = .{ .kind = .head, .name = "foo" } } });
        defer result.deinit();
    }
    try addFile(repo_kind, repo_opts, &repo, io, allocator, "f.txt/g.txt", "hi");
    _ = try repo.commit(io, allocator, .{ .message = "c" });
    {
        var result = try repo.switchDir(io, allocator, .{ .target = .{ .ref = .{ .kind = .head, .name = "master" } } });
        defer result.deinit();
    }
    {
        var merge = try repo.merge(io, allocator, .{ .kind = .full, .action = .{ .new = .{ .source = &.{.{ .ref = .{ .kind = .head, .name = "foo" } }} } } }, null);
        defer merge.deinit();
        try std.testing.expect(.conflict == merge.result);
    }

    // make sure renamed file exists
    var renamed_file = try repo.core.work_dir.openFile(io, "f.txt~master", .{});
    defer renamed_file.close(io);

    {
        var root = try ui.rootWidget(repo_kind, repo_opts, &repo, io, allocator, .status);
        defer root.deinit(allocator);

        {
            const grid = try root.getGrid().?.toString(allocator);
            defer allocator.free(grid);

            var grid_without_tabs = grid;
            for (0..3) |_| {
                grid_without_tabs = grid_without_tabs[std.mem.findScalar(u8, grid_without_tabs, '\n').? + 1 ..];
            }

            try std.testing.expectEqualStrings(
                \\┌─────────┐                                                                     
                \\│added (1)│ not added (1)  not tracked (1)                                      
                \\└─────────┘                                                                     
                \\   ┌───────────┐    ┌──────────────────────────────────────────────────────────┐
                \\ + │f.txt/g.txt│    │                                                          │
                \\   └───────────┘    │ diff --git a/f.txt/g.txt b/f.txt/g.txt                   │
                \\                    │ new file mode 100644                                     │
                \\                    │ index 0000000..32f95c0                                   │
                \\                    │ --- a/f.txt/g.txt                                        │
                \\                    │ +++ b/f.txt/g.txt                                        │
                \\                    │                                                          │
                \\                    │                                                          │
                \\                    │                                                          │
                \\                    │ @@ -0,0 +1,1 @@                                          │
                \\                    │ + hi                                                     │
                \\                    │                                                          │
                \\                    │                                                          │
                \\                    └──────────────────────────────────────────────────────────┘
            , grid_without_tabs);
        }

        try ui.input(repo_kind, repo_opts, &root, allocator, .arrow_down);
        try ui.input(repo_kind, repo_opts, &root, allocator, .arrow_right);

        {
            const grid = try root.getGrid().?.toString(allocator);
            defer allocator.free(grid);

            var grid_without_tabs = grid;
            for (0..3) |_| {
                grid_without_tabs = grid_without_tabs[std.mem.findScalar(u8, grid_without_tabs, '\n').? + 1 ..];
            }

            try std.testing.expectEqualStrings(
                \\           ╔═════════════╗                                                      
                \\ added (1) ║not added (1)║ not tracked (1)                                      
                \\           ╚═════════════╝                                                      
                \\   ┌─────┐          ┌──────────────────────────────────────────────────────────┐
                \\ ≠ │f.txt│          │                                                          │
                \\   └─────┘          └──────────────────────────────────────────────────────────┘
            , grid_without_tabs);
        }

        try ui.input(repo_kind, repo_opts, &root, allocator, .arrow_right);

        {
            const grid = try root.getGrid().?.toString(allocator);
            defer allocator.free(grid);

            var grid_without_tabs = grid;
            for (0..3) |_| {
                grid_without_tabs = grid_without_tabs[std.mem.findScalar(u8, grid_without_tabs, '\n').? + 1 ..];
            }

            try std.testing.expectEqualStrings(
                \\                          ╔═══════════════╗                                     
                \\ added (1)  not added (1) ║not tracked (1)║                                     
                \\                          ╚═══════════════╝                                     
                \\   ┌────────────┐   ┌──────────────────────────────────────────────────────────┐
                \\ ? │f.txt~master│   │                                                          │
                \\   └────────────┘   │ diff --git a/f.txt~master b/f.txt~master                 │
                \\                    │ new file mode 100644                                     │
                \\                    │ index 0000000..32f95c0                                   │
                \\                    │ --- a/f.txt~master                                       │
                \\                    │ +++ b/f.txt~master                                       │
                \\                    │                                                          │
                \\                    │                                                          │
                \\                    │                                                          │
                \\                    │ @@ -0,0 +1,1 @@                                          │
                \\                    │ + hi                                                     │
                \\                    │                                                          │
                \\                    │                                                          │
                \\                    └──────────────────────────────────────────────────────────┘
            , grid_without_tabs);
        }
    }

    // generate diff
    var status = try repo.status(io, allocator);
    defer status.deinit(allocator);
    var file_iter = try repo.filePairs(io, allocator, .{
        .work_dir = .{
            .conflict_diff_kind = .target,
            .status = &status,
        },
    });
    if (try file_iter.next()) |*line_iter_pair_ptr| {
        var line_iter_pair = line_iter_pair_ptr.*;
        defer line_iter_pair.deinit();
        try std.testing.expectEqualStrings("f.txt", line_iter_pair.path);
    } else {
        return error.DiffResultExpected;
    }

    // ensure merge cannot be run again while there are unresolved conflicts
    {
        // can't merge again with an unresolved merge
        {
            var result_or_err = repo.merge(io, allocator, .{ .kind = .full, .action = .{ .new = .{ .source = &.{.{ .ref = .{ .kind = .head, .name = "foo" } }} } } }, null);
            if (result_or_err) |*result| {
                defer result.deinit();
                return error.ExpectedMergeToNotFinish;
            } else |err| switch (err) {
                error.UnfinishedMergeInProgress => {},
                else => |e| return e,
            }
        }

        // can't continue merge with unresolved conflicts
        {
            var result_or_err = repo.merge(io, allocator, .{ .kind = .full, .action = .cont }, null);
            if (result_or_err) |*result| {
                defer result.deinit();
                return error.ExpectedMergeToNotFinish;
            } else |err| switch (err) {
                error.CannotContinueMergeWithUnresolvedConflicts => {},
                else => |e| return e,
            }
        }
    }

    // resolve conflict
    try repo.add(io, allocator, &.{"f.txt"});
    {
        var merge = try repo.merge(io, allocator, .{ .kind = .full, .action = .cont }, null);
        defer merge.deinit();
        try std.testing.expect(.success == merge.result);
    }

    // if we try merging foo again, it does nothing
    {
        var merge = try repo.merge(io, allocator, .{ .kind = .full, .action = .{ .new = .{ .source = &.{.{ .ref = .{ .kind = .head, .name = "foo" } }} } } }, null);
        defer merge.deinit();
        try std.testing.expect(.nothing == merge.result);
    }
}

fn testMergeConflictDirFile(comptime repo_kind: rp.RepoKind, comptime repo_opts: rp.RepoOpts(repo_kind)) !void {
    const io = std.testing.io;
    const allocator = std.testing.allocator;

    // create the temp dir
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const temp_path = try temp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(temp_path);

    const work_path = try std.Io.Dir.path.join(allocator, &.{ temp_path, "repo" });
    defer allocator.free(work_path);

    {
        var repo = try rp.Repo(repo_kind, repo_opts).init(io, allocator, .{ .path = work_path });
        defer repo.deinit(io, allocator);
    }

    var repo = try rp.Repo(repo_kind, repo_opts).open(io, allocator, .{ .path = work_path });
    defer repo.deinit(io, allocator);

    // A --- B --- D [master]
    //  \         /
    //   \       /
    //    `---- C [foo]

    try addFile(repo_kind, repo_opts, &repo, io, allocator, "hi.txt", "hi");
    _ = try repo.commit(io, allocator, .{ .message = "a" });
    try repo.addBranch(io, .{ .name = "foo" });
    try addFile(repo_kind, repo_opts, &repo, io, allocator, "f.txt/g.txt", "hi");
    _ = try repo.commit(io, allocator, .{ .message = "b" });
    {
        var result = try repo.switchDir(io, allocator, .{ .target = .{ .ref = .{ .kind = .head, .name = "foo" } } });
        defer result.deinit();
    }
    try addFile(repo_kind, repo_opts, &repo, io, allocator, "f.txt", "hi");
    _ = try repo.commit(io, allocator, .{ .message = "c" });
    {
        var result = try repo.switchDir(io, allocator, .{ .target = .{ .ref = .{ .kind = .head, .name = "master" } } });
        defer result.deinit();
    }
    {
        var merge = try repo.merge(io, allocator, .{ .kind = .full, .action = .{ .new = .{ .source = &.{.{ .ref = .{ .kind = .head, .name = "foo" } }} } } }, null);
        defer merge.deinit();
        try std.testing.expect(.conflict == merge.result);
    }

    // make sure renamed file exists
    var renamed_file = try repo.core.work_dir.openFile(io, "f.txt~foo", .{});
    defer renamed_file.close(io);

    {
        var root = try ui.rootWidget(repo_kind, repo_opts, &repo, io, allocator, .status);
        defer root.deinit(allocator);

        {
            const grid = try root.getGrid().?.toString(allocator);
            defer allocator.free(grid);

            var grid_without_tabs = grid;
            for (0..3) |_| {
                grid_without_tabs = grid_without_tabs[std.mem.findScalar(u8, grid_without_tabs, '\n').? + 1 ..];
            }

            try std.testing.expectEqualStrings(
                \\           ┌─────────────┐                                                      
                \\ added (0) │not added (1)│ not tracked (1)                                      
                \\           └─────────────┘                                                      
                \\   ┌─────┐          ┌──────────────────────────────────────────────────────────┐
                \\ ≠ │f.txt│          │                                                          │
                \\   └─────┘          └──────────────────────────────────────────────────────────┘
            , grid_without_tabs);
        }

        try ui.input(repo_kind, repo_opts, &root, allocator, .arrow_down);
        try ui.input(repo_kind, repo_opts, &root, allocator, .arrow_right);

        {
            const grid = try root.getGrid().?.toString(allocator);
            defer allocator.free(grid);

            var grid_without_tabs = grid;
            for (0..3) |_| {
                grid_without_tabs = grid_without_tabs[std.mem.findScalar(u8, grid_without_tabs, '\n').? + 1 ..];
            }

            try std.testing.expectEqualStrings(
                \\                          ╔═══════════════╗                                     
                \\ added (0)  not added (1) ║not tracked (1)║                                     
                \\                          ╚═══════════════╝                                     
                \\   ┌─────────┐      ┌──────────────────────────────────────────────────────────┐
                \\ ? │f.txt~foo│      │                                                          │
                \\   └─────────┘      │ diff --git a/f.txt~foo b/f.txt~foo                       │
                \\                    │ new file mode 100644                                     │
                \\                    │ index 0000000..32f95c0                                   │
                \\                    │ --- a/f.txt~foo                                          │
                \\                    │ +++ b/f.txt~foo                                          │
                \\                    │                                                          │
                \\                    │                                                          │
                \\                    │                                                          │
                \\                    │ @@ -0,0 +1,1 @@                                          │
                \\                    │ + hi                                                     │
                \\                    │                                                          │
                \\                    │                                                          │
                \\                    └──────────────────────────────────────────────────────────┘
            , grid_without_tabs);
        }
    }

    // generate diff
    var status = try repo.status(io, allocator);
    defer status.deinit(allocator);
    var file_iter = try repo.filePairs(io, allocator, .{
        .work_dir = .{
            .conflict_diff_kind = .target,
            .status = &status,
        },
    });
    if (try file_iter.next()) |*line_iter_pair_ptr| {
        var line_iter_pair = line_iter_pair_ptr.*;
        defer line_iter_pair.deinit();
        return error.DiffResultNotExpected;
    }

    // ensure merge cannot be run again while there are unresolved conflicts
    {
        // can't merge again with an unresolved merge
        {
            var result_or_err = repo.merge(io, allocator, .{ .kind = .full, .action = .{ .new = .{ .source = &.{.{ .ref = .{ .kind = .head, .name = "foo" } }} } } }, null);
            if (result_or_err) |*result| {
                defer result.deinit();
                return error.ExpectedMergeToNotFinish;
            } else |err| switch (err) {
                error.UnfinishedMergeInProgress => {},
                else => |e| return e,
            }
        }

        // can't continue merge with unresolved conflicts
        {
            var result_or_err = repo.merge(io, allocator, .{ .kind = .full, .action = .cont }, null);
            if (result_or_err) |*result| {
                defer result.deinit();
                return error.ExpectedMergeToNotFinish;
            } else |err| switch (err) {
                error.CannotContinueMergeWithUnresolvedConflicts => {},
                else => |e| return e,
            }
        }
    }

    // resolve conflict
    try repo.add(io, allocator, &.{"f.txt"});
    {
        var merge = try repo.merge(io, allocator, .{ .kind = .full, .action = .cont }, null);
        defer merge.deinit();
        try std.testing.expect(.success == merge.result);
    }

    // if we try merging foo again, it does nothing
    {
        var merge = try repo.merge(io, allocator, .{ .kind = .full, .action = .{ .new = .{ .source = &.{.{ .ref = .{ .kind = .head, .name = "foo" } }} } } }, null);
        defer merge.deinit();
        try std.testing.expect(.nothing == merge.result);
    }
}

test "merge conflict binary" {
    try testMergeConflictBinary(.git, .{ .is_test = true }, .diff3, .binary);
    try testMergeConflictBinary(.xit, .{ .is_test = true }, .patch, .binary);
    try testMergeConflictBinary(.xit, .{ .is_test = true }, .patch, .base);
    try testMergeConflictBinary(.xit, .{ .is_test = true }, .patch, .target);
    try testMergeConflictBinary(.xit, .{ .is_test = true }, .patch, .source);
    try testMergeConflictBinary(.xit, .{ .is_test = true }, .patch, .target_text);
    try testMergeConflictBinary(.xit, .{ .is_test = true }, .patch, .source_text);
    try testMergeConflictBinary(.xit, .{ .is_test = true }, .diff3, .source_text);
    try testMergeConflictBinary(.xit, .{ .is_test = true }, .patch, .target_neighbors);
    try testMergeConflictBinary(.xit, .{ .is_test = true }, .patch, .source_neighbors);
    try testMergeConflictBinary(.xit, .{ .is_test = true }, .patch, .shared_text);
    try testMergeConflictBinary(.xit, .{ .is_test = true }, .diff3, .shared_text);
    try testMergeConflictBinary(.xit, .{ .is_test = true }, .patch, .empty_text);
    try testMergeConflictBinary(.xit, .{ .is_test = true }, .patch, .initial_binary);
    try testMergeConflictBinary(.xit, .{ .is_test = true }, .patch, .deleted_text);
    try testMergeConflictBinary(.xit, .{ .is_test = true }, .patch, .text_conflict);
    try testMergeConflictBinary(.xit, .{ .is_test = true }, .diff3, .source_neighbors);
    try testMergeConflictBinary(.xit, .{ .is_test = true }, .patch, .first_parent);
}

/// tests binary conflicts and transitions between binary and text
fn testMergeConflictBinary(
    comptime repo_kind: rp.RepoKind,
    comptime repo_opts: rp.RepoOpts(repo_kind),
    algo: mrg.MergeAlgorithm,
    case: enum { binary, base, target, source, target_text, source_text, target_neighbors, source_neighbors, shared_text, empty_text, initial_binary, deleted_text, text_conflict, first_parent },
) !void {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    errdefer std.debug.print("binary merge: {s}, {s}, {s}\n", .{ @tagName(repo_kind), @tagName(algo), @tagName(case) });

    // create the temp dir
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const temp_path = try temp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(temp_path);

    const work_path = try std.Io.Dir.path.join(allocator, &.{ temp_path, "repo" });
    defer allocator.free(work_path);

    {
        var repo = try rp.Repo(repo_kind, repo_opts).init(io, allocator, .{ .path = work_path });
        defer repo.deinit(io, allocator);
    }

    var repo = try rp.Repo(repo_kind, repo_opts).open(io, allocator, .{ .path = work_path });
    defer repo.deinit(io, allocator);

    if (case != .binary) {
        const initial = "a\nb\nc\nd\ne";
        const binary = "\xffbinary";
        const target = "a\nB\nc\nd\ne";
        const neighboring = case == .shared_text or case == .target_neighbors or case == .source_neighbors;
        const source = if (case == .text_conflict) "a\nother\nc\nd\ne" else if (neighboring) "a\nb\nC\nd\ne" else "a\nb\nc\nd\nE";
        const histories = [_][]const ?[]const u8{
            switch (case) {
                .base => &.{ initial, binary },
                .initial_binary => &.{ binary, null, "\xfebinary", "", initial },
                .deleted_text => &.{ "older text", null, binary, initial },
                .shared_text, .first_parent => &.{ initial, binary, initial },
                .empty_text => &.{ initial, binary, initial, binary, "", initial },
                else => &.{initial},
            },
            switch (case) {
                .target => &.{ target, binary },
                .target_text, .target_neighbors => &.{ binary, initial, target },
                else => &.{target},
            },
            switch (case) {
                .source => &.{ source, binary },
                .source_text => &.{ binary, "\xfebinary", "a\nb\nc\nd\nchanged", source },
                .source_neighbors, .text_conflict => &.{ binary, source },
                else => &.{source},
            },
        };
        var oids: [3][hash.hexLen(repo_opts.hash)]u8 = undefined;
        var root_oid: [hash.hexLen(repo_opts.hash)]u8 = undefined;
        for (histories, 0..) |history, side| {
            var parent_oid_maybe: ?[hash.hexLen(repo_opts.hash)]u8 = if (side == 0) null else if (side == 2 and case == .first_parent) root_oid else oids[0];
            for (history, 0..) |content_maybe, i| {
                if (content_maybe) |content| {
                    try addFile(repo_kind, repo_opts, &repo, io, allocator, "bin", content);
                } else {
                    try repo.remove(io, allocator, &.{"bin"}, .{});
                }
                const oid = try repo.commit(io, allocator, .{
                    .message = "edit",
                    .parent_oids = if (parent_oid_maybe) |parent_oid| &.{parent_oid} else null,
                    .timestamp = 1 + side * 10 + i,
                });
                if (side == 0 and i == 0) root_oid = oid;
                oids[side] = oid;
                var iter = try df.LineIterator(repo_kind, repo_opts).initFromTestBuffer(allocator, content_maybe orelse "");
                defer iter.deinit();
                const is_binary = !std.unicode.utf8ValidateSlice(content_maybe orelse "");
                try std.testing.expectEqual(is_binary, iter.source == .binary);

                if (repo_kind == .xit) {
                    try repo.patchAll(io, allocator, null);
                    const moment = try repo.core.latestMoment();
                    const snapshot = (try moment.cursor.readPath(void, &.{
                        .{ .hash_map_get = .{ .value = hash.hashInt(repo_opts.hash, "commit-id->snapshot") } },
                        .{ .hash_map_get = .{ .value = try hash.hexToInt(repo_opts.hash, &oid) } },
                    })).?;
                    const parent_snapshot_maybe = if (is_binary and parent_oid_maybe != null)
                        (try moment.cursor.readPath(void, &.{
                            .{ .hash_map_get = .{ .value = hash.hashInt(repo_opts.hash, "commit-id->snapshot") } },
                            .{ .hash_map_get = .{ .value = try hash.hexToInt(repo_opts.hash, &parent_oid_maybe.?) } },
                        })).?
                    else
                        null;
                    // binary commits only record the commit, keeping the text fields
                    const missing = case == .initial_binary and side == 0 and i < 3;
                    for ([_]patch.FileField{ .patch, .oid, .edit_set, .edit_list, .lines }) |field| {
                        const entry_slot = try snapshot.readPathSlot(void, &.{
                            .{ .hash_map_get = .{ .value = hash.hashInt(repo_opts.hash, "bin") } },
                            .{ .array_list_get = @backingInt(field) },
                        });
                        if (field == .patch) try std.testing.expectEqual(!missing, if (entry_slot) |slot| slot.tag != .none else false);
                        if (parent_snapshot_maybe) |parent_snapshot| {
                            const parent_slot = try parent_snapshot.readPathSlot(void, &.{
                                .{ .hash_map_get = .{ .value = hash.hashInt(repo_opts.hash, "bin") } },
                                .{ .array_list_get = @backingInt(field) },
                            });
                            try std.testing.expectEqualDeep(parent_slot, entry_slot);
                        }
                    }
                }
                parent_oid_maybe = oid;
            }
            if (side == 1) try repo.addBranch(io, .{ .name = "target" });
        }
        if (case == .first_parent) {
            // the merge base is the second parent, so patch selection reaches
            // back past its binary transition to the original text commit
            oids[2] = try repo.commit(io, allocator, .{ .message = "merge", .parent_oids = &.{ oids[2], oids[0] }, .allow_empty = true, .timestamp = 30 });
        }
        {
            var result = try repo.switchDir(io, allocator, .{ .target = .{ .ref = .{ .kind = .head, .name = "target" } } });
            defer result.deinit();
        }
        var merge = try repo.merge(io, allocator, .{ .kind = .full, .action = .{ .new = .{ .algo = algo, .source = &.{.{ .oid = &oids[2] }} } } }, null);
        defer merge.deinit();
        try std.testing.expectEqualStrings(&oids[0], &merge.base_oid);
        const binary_conflict = case == .base or case == .target or case == .source;
        const text_conflict = case == .text_conflict or (neighboring and algo == .diff3);
        try std.testing.expectEqual(binary_conflict or text_conflict, merge.result == .conflict);
        const content = try repo.core.work_dir.readFileAlloc(io, "bin", allocator, .limited(4096));
        defer allocator.free(content);
        if (binary_conflict) {
            try std.testing.expectEqualStrings(if (case == .source) binary else source, content);
        } else if (text_conflict) {
            try std.testing.expect(std.mem.find(u8, content, "<<<<<<<") != null);
            try std.testing.expect(std.mem.find(u8, content, "B") != null);
            try std.testing.expect(std.mem.find(u8, content, if (case == .text_conflict) "other" else "C") != null);
        } else {
            try std.testing.expect(merge.result == .success);
            try std.testing.expectEqualStrings(if (neighboring) "a\nB\nC\nd\ne" else "a\nB\nc\nd\nE", content);
        }
        return;
    }

    // A --- B --------- D [master]
    //  \               /
    //   \             /
    //    C ---------- [foo]

    var bin: [256]u8 = @splat(0);
    for (&bin, 0..) |*byte, i| {
        if (i % 2 == 1) {
            byte.* = '\n';
        } else {
            byte.* = @intCast(i % 255);
        }
    }

    try addFile(repo_kind, repo_opts, &repo, io, allocator, "bin", &bin);
    _ = try repo.commit(io, allocator, .{ .message = "a" });

    try repo.addBranch(io, .{ .name = "foo" });

    {
        var result = try repo.switchDir(io, allocator, .{ .target = .{ .ref = .{ .kind = .head, .name = "foo" } } });
        defer result.deinit();
    }

    bin[0] = 1;

    try addFile(repo_kind, repo_opts, &repo, io, allocator, "bin", &bin);
    _ = try repo.commit(io, allocator, .{ .message = "c" });

    {
        var result = try repo.switchDir(io, allocator, .{ .target = .{ .ref = .{ .kind = .head, .name = "master" } } });
        defer result.deinit();
    }

    bin[0] = 2;

    try addFile(repo_kind, repo_opts, &repo, io, allocator, "bin", &bin);
    _ = try repo.commit(io, allocator, .{ .message = "b" });

    {
        var merge = try repo.merge(io, allocator, .{ .kind = .full, .action = .{ .new = .{ .algo = algo, .source = &.{.{ .ref = .{ .kind = .head, .name = "foo" } }} } } }, null);
        defer merge.deinit();
        try std.testing.expect(.conflict == merge.result);
    }

    {
        var root = try ui.rootWidget(repo_kind, repo_opts, &repo, io, allocator, .status);
        defer root.deinit(allocator);

        const grid = try root.getGrid().?.toString(allocator);
        defer allocator.free(grid);

        var grid_without_tabs = grid;
        for (0..3) |_| {
            grid_without_tabs = grid_without_tabs[std.mem.findScalar(u8, grid_without_tabs, '\n').? + 1 ..];
        }

        try std.testing.expectEqualStrings(
            \\           ┌─────────────┐                                                      
            \\ added (0) │not added (1)│ not tracked (0)                                      
            \\           └─────────────┘                                                      
            \\   ┌───┐            ┌──────────────────────────────────────────────────────────┐
            \\ ≠ │bin│            │                                                          │
            \\   └───┘            │ diff --git a/bin b/bin                                   │
            \\                    │ index 6071ef1..47e3b37 100644                            │
            \\                    │ --- a/bin                                                │
            \\                    │ +++ b/bin                                                │
            \\                    │                                                          │
            \\                    │                                                          │
            \\                    └──────────────────────────────────────────────────────────┘
        , grid_without_tabs);
    }

    // verify no lines are longer than one byte
    // so we know that conflict markers haven't been added
    {
        const bin_file_content = try repo.core.work_dir.readFileAlloc(io, "bin", allocator, .limited(1024));
        defer allocator.free(bin_file_content);
        var iter = std.mem.splitScalar(u8, bin_file_content, '\n');
        while (iter.next()) |line| {
            try std.testing.expect(line.len <= 1);
        }
    }

    // resolve conflict
    try repo.add(io, allocator, &.{"bin"});
    {
        var merge = try repo.merge(io, allocator, .{ .kind = .full, .action = .cont }, null);
        defer merge.deinit();
        try std.testing.expect(.success == merge.result);
    }

    // if we try merging foo again, it does nothing
    {
        var merge = try repo.merge(io, allocator, .{ .kind = .full, .action = .{ .new = .{ .source = &.{.{ .ref = .{ .kind = .head, .name = "foo" } }} } } }, null);
        defer merge.deinit();
        try std.testing.expect(.nothing == merge.result);
    }

    // replace bin with a text file containing a single line that
    // is too long, and assert that it is considered a binary file
    {
        const file = try repo.core.work_dir.createFile(io, "bin", .{ .truncate = true, .read = true });
        defer file.close(io);
        while (try file.length(io) < repo_opts.max_line_size) {
            try file.writeStreamingAll(io, &@as([256]u8, @splat(' ')));
        }

        var status = try repo.status(io, allocator);
        defer status.deinit(allocator);
        var file_iter = try repo.filePairs(io, allocator, .{
            .work_dir = .{
                .conflict_diff_kind = .target,
                .status = &status,
            },
        });
        if (try file_iter.next()) |*line_iter_pair_ptr| {
            var line_iter_pair = line_iter_pair_ptr.*;
            defer line_iter_pair.deinit();
            try std.testing.expect(.binary == line_iter_pair.b.source);
        } else {
            return error.DiffResultExpected;
        }
    }
}

test "merge conflict shuffle" {
    try testMergeConflictShuffle(.git, .{ .is_test = true });
    try testMergeConflictShuffle(.xit, .{ .is_test = true });
}

/// demonstrates an example of git shuffling lines unexpectedly
/// when auto-resolving a merge conflict
fn testMergeConflictShuffle(comptime repo_kind: rp.RepoKind, comptime repo_opts: rp.RepoOpts(repo_kind)) !void {
    const io = std.testing.io;
    const allocator = std.testing.allocator;

    // create the temp dir
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const temp_path = try temp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(temp_path);

    // from https://pijul.org/manual/why_pijul.html
    {
        const work_path = try std.Io.Dir.path.join(allocator, &.{ temp_path, "simple" });
        defer allocator.free(work_path);

        {
            var repo = try rp.Repo(repo_kind, repo_opts).init(io, allocator, .{ .path = work_path });
            defer repo.deinit(io, allocator);
        }

        var repo = try rp.Repo(repo_kind, repo_opts).open(io, allocator, .{ .path = work_path });
        defer repo.deinit(io, allocator);

        // A --- B --- C --- E [master]
        //  \               /
        //   \             /
        //    `---------- D [foo]

        try addFile(repo_kind, repo_opts, &repo, io, allocator, "f.txt",
            \\a
            \\b
        );
        _ = try repo.commit(io, allocator, .{ .message = "a" });
        try repo.addBranch(io, .{ .name = "foo" });
        try addFile(repo_kind, repo_opts, &repo, io, allocator, "f.txt",
            \\g
            \\a
            \\b
        );
        _ = try repo.commit(io, allocator, .{ .message = "b" });
        try addFile(repo_kind, repo_opts, &repo, io, allocator, "f.txt",
            \\a
            \\b
            \\g
            \\a
            \\b
        );
        _ = try repo.commit(io, allocator, .{ .message = "c" });
        {
            var result = try repo.switchDir(io, allocator, .{ .target = .{ .ref = .{ .kind = .head, .name = "foo" } } });
            defer result.deinit();
        }
        try addFile(repo_kind, repo_opts, &repo, io, allocator, "f.txt",
            \\a
            \\x
            \\b
        );
        _ = try repo.commit(io, allocator, .{ .message = "d" });
        {
            var result = try repo.switchDir(io, allocator, .{ .target = .{ .ref = .{ .kind = .head, .name = "master" } } });
            defer result.deinit();
        }
        {
            var merge = try repo.merge(io, allocator, .{ .kind = .full, .action = .{ .new = .{ .source = &.{.{ .ref = .{ .kind = .head, .name = "foo" } }} } } }, null);
            defer merge.deinit();
            try std.testing.expect(.success == merge.result);

            // verify f.txt has been autoresolved
            const f_txt_content = try repo.core.work_dir.readFileAlloc(io, "f.txt", allocator, .limited(1024));
            defer allocator.free(f_txt_content);
            switch (repo_kind) {
                // git shuffles lines
                .git => try std.testing.expectEqualStrings(
                    \\a
                    \\x
                    \\b
                    \\g
                    \\a
                    \\b
                ,
                    f_txt_content,
                ),
                // xit does not!
                .xit => try std.testing.expectEqualStrings(
                    \\a
                    \\b
                    \\g
                    \\a
                    \\x
                    \\b
                ,
                    f_txt_content,
                ),
            }
        }

        // generate diff
        var status = try repo.status(io, allocator);
        defer status.deinit(allocator);
        var file_iter = try repo.filePairs(io, allocator, .{
            .work_dir = .{
                .conflict_diff_kind = .target,
                .status = &status,
            },
        });
        if (try file_iter.next()) |*line_iter_pair_ptr| {
            var line_iter_pair = line_iter_pair_ptr.*;
            defer line_iter_pair.deinit();
            return error.DiffResultNotExpected;
        }

        // if we try merging foo again, it does nothing
        {
            var merge = try repo.merge(io, allocator, .{ .kind = .full, .action = .{ .new = .{ .source = &.{.{ .ref = .{ .kind = .head, .name = "foo" } }} } } }, null);
            defer merge.deinit();
            try std.testing.expect(.nothing == merge.result);
        }
    }

    // from https://tahoe-lafs.org/~zooko/badmerge/concrete-good-semantics.html
    {
        const work_path = try std.Io.Dir.path.join(allocator, &.{ temp_path, "concrete" });
        defer allocator.free(work_path);

        {
            var repo = try rp.Repo(repo_kind, repo_opts).init(io, allocator, .{ .path = work_path });
            defer repo.deinit(io, allocator);
        }

        var repo = try rp.Repo(repo_kind, repo_opts).open(io, allocator, .{ .path = work_path });
        defer repo.deinit(io, allocator);

        // A --- B --- C --- E [master]
        //  \               /
        //   \             /
        //    `---------- D [foo]

        try addFile(repo_kind, repo_opts, &repo, io, allocator, "f.txt",
            \\int square(int x) {
            \\  int y = x;
            \\  /* Update y to equal the result. */
            \\  /* Question: what is the order of magnitude of this algorithm with respect to x? */
            \\  for (int i = 0; i < x; i++) y += x;
            \\  return y;
            \\}
        );
        _ = try repo.commit(io, allocator, .{ .message = "a" });
        try repo.addBranch(io, .{ .name = "foo" });
        try addFile(repo_kind, repo_opts, &repo, io, allocator, "f.txt",
            \\int very_slow_square(int x) {
            \\  int y = 0;
            \\  /* Update y to equal the result. */
            \\  /* Question: what is the order of magnitude of this algorithm with respect to x? */
            \\  for (int i = 0; i < x; i++)
            \\    for (int j = 0; j < x; j++)
            \\      y += 1;
            \\  return y;
            \\}
            \\
            \\int square(int x) {
            \\  int y = x;
            \\  /* Update y to equal the result. */
            \\  /* Question: what is the order of magnitude of this algorithm with respect to x? */
            \\  for (int i = 0; i < x; i++) y += x;
            \\  return y;
            \\}
        );
        _ = try repo.commit(io, allocator, .{ .message = "b" });
        try addFile(repo_kind, repo_opts, &repo, io, allocator, "f.txt",
            \\int square(int x) {
            \\  int y = x;
            \\  /* Update y to equal the result. */
            \\  /* Question: what is the order of magnitude of this algorithm with respect to x? */
            \\  return y * x;
            \\}
            \\
            \\int very_slow_square(int x) {
            \\  int y = 0;
            \\  /* Update y to equal the result. */
            \\  /* Question: what is the order of magnitude of this algorithm with respect to x? */
            \\  for (int i = 0; i < x; i++)
            \\    for (int j = 0; j < x; j++)
            \\      y += 1;
            \\  return y;
            \\}
            \\
            \\int slow_square(int x) {
            \\  int y = x;
            \\  /* Update y to equal the result. */
            \\  /* Question: what is the order of magnitude of this algorithm with respect to x? */
            \\  for (int i = 0; i < x; i++) y += x;
            \\  return y;
            \\}
        );
        _ = try repo.commit(io, allocator, .{ .message = "c" });
        {
            var result = try repo.switchDir(io, allocator, .{ .target = .{ .ref = .{ .kind = .head, .name = "foo" } } });
            defer result.deinit();
        }
        try addFile(repo_kind, repo_opts, &repo, io, allocator, "f.txt",
            \\int square(int x) {
            \\  int y = 0;
            \\  /* Update y to equal the result. */
            \\  /* Question: what is the order of magnitude of this algorithm with respect to x? */
            \\  for (int i = 0; i < x; i++) y += x;
            \\  return y;
            \\}
        );
        _ = try repo.commit(io, allocator, .{ .message = "d" });
        {
            var result = try repo.switchDir(io, allocator, .{ .target = .{ .ref = .{ .kind = .head, .name = "master" } } });
            defer result.deinit();
        }
        {
            var merge = try repo.merge(io, allocator, .{ .kind = .full, .action = .{ .new = .{ .source = &.{.{ .ref = .{ .kind = .head, .name = "foo" } }} } } }, null);
            defer merge.deinit();

            const f_txt_content = try repo.core.work_dir.readFileAlloc(io, "f.txt", allocator, .limited(1024));
            defer allocator.free(f_txt_content);
            switch (repo_kind) {
                .git => {
                    try std.testing.expectEqualStrings(
                        \\int square(int x) {
                        \\  int y = 0;
                        \\  /* Update y to equal the result. */
                        \\  /* Question: what is the order of magnitude of this algorithm with respect to x? */
                        \\  return y * x;
                        \\}
                        \\
                        \\int very_slow_square(int x) {
                        \\  int y = 0;
                        \\  /* Update y to equal the result. */
                        \\  /* Question: what is the order of magnitude of this algorithm with respect to x? */
                        \\  for (int i = 0; i < x; i++)
                        \\    for (int j = 0; j < x; j++)
                        \\      y += 1;
                        \\  return y;
                        \\}
                        \\
                        \\int slow_square(int x) {
                        \\  int y = x;
                        \\  /* Update y to equal the result. */
                        \\  /* Question: what is the order of magnitude of this algorithm with respect to x? */
                        \\  for (int i = 0; i < x; i++) y += x;
                        \\  return y;
                        \\}
                    , f_txt_content);
                },
                .xit => {
                    try std.testing.expect(.success == merge.result);
                    try std.testing.expectEqualStrings(
                        \\int square(int x) {
                        \\  int y = x;
                        \\  /* Update y to equal the result. */
                        \\  /* Question: what is the order of magnitude of this algorithm with respect to x? */
                        \\  return y * x;
                        \\}
                        \\
                        \\int very_slow_square(int x) {
                        \\  int y = 0;
                        \\  /* Update y to equal the result. */
                        \\  /* Question: what is the order of magnitude of this algorithm with respect to x? */
                        \\  for (int i = 0; i < x; i++)
                        \\    for (int j = 0; j < x; j++)
                        \\      y += 1;
                        \\  return y;
                        \\}
                        \\
                        \\int slow_square(int x) {
                        \\  int y = 0;
                        \\  /* Update y to equal the result. */
                        \\  /* Question: what is the order of magnitude of this algorithm with respect to x? */
                        \\  for (int i = 0; i < x; i++) y += x;
                        \\  return y;
                        \\}
                    , f_txt_content);
                },
            }
        }
    }
}

test "cherry-pick" {
    try testCherryPick(.git, .{ .is_test = true });
    try testCherryPick(.xit, .{ .is_test = true });
}

fn testCherryPick(comptime repo_kind: rp.RepoKind, comptime repo_opts: rp.RepoOpts(repo_kind)) !void {
    const io = std.testing.io;
    const allocator = std.testing.allocator;

    // create the temp dir
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const temp_path = try temp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(temp_path);

    const work_path = try std.Io.Dir.path.join(allocator, &.{ temp_path, "repo" });
    defer allocator.free(work_path);

    {
        var repo = try rp.Repo(repo_kind, repo_opts).init(io, allocator, .{ .path = work_path });
        defer repo.deinit(io, allocator);
    }

    var repo = try rp.Repo(repo_kind, repo_opts).open(io, allocator, .{ .path = work_path });
    defer repo.deinit(io, allocator);

    // A --- B ------------ D' [master]
    //        \
    //         \
    //          C --- D --- E [foo]

    try addFile(repo_kind, repo_opts, &repo, io, allocator, "readme.md", "a");
    _ = try repo.commit(io, allocator, .{ .message = "a" });
    try addFile(repo_kind, repo_opts, &repo, io, allocator, "readme.md", "b");
    _ = try repo.commit(io, allocator, .{ .message = "b" });
    try repo.addBranch(io, .{ .name = "foo" });
    {
        var result = try repo.switchDir(io, allocator, .{ .target = .{ .ref = .{ .kind = .head, .name = "foo" } } });
        defer result.deinit();
    }
    // commit c will be the parent of the cherry-picked commit,
    // and it is modifying a different file, so it shouldn't
    // cause a conflict.
    try addFile(repo_kind, repo_opts, &repo, io, allocator, "stuff.md", "c");
    _ = try repo.commit(io, allocator, .{ .message = "c" });
    try addFile(repo_kind, repo_opts, &repo, io, allocator, "readme.md", "d");
    const message = "d\n\nmessage body\n";
    for ([_][]const u8{ "bob <bob@example.com> nope +0000", "bob <bob@example.com> 123", "bob <bob@example.com> 123 +00x0", "bob <bob@example.com> 123 +0000 extra" }) |identity| {
        try std.testing.expectError(error.InvalidCommitIdentity, repo.commit(io, allocator, .{ .message = message, .committer = identity }));
    }
    const commit_d = try repo.commit(io, allocator, .{ .message = message, .author = "alice <alice@example.com> 123 +0530 \t", .committer = "bob <bob@example.com> 456 -0700 \t", .timestamp = 456 });
    try addFile(repo_kind, repo_opts, &repo, io, allocator, "readme.md", "e");
    _ = try repo.commit(io, allocator, .{ .message = "e" });
    {
        var result = try repo.switchDir(io, allocator, .{ .target = .{ .ref = .{ .kind = .head, .name = "master" } } });
        defer result.deinit();
    }

    // count open files through io, including files created by the merge
    var files = struct {
        threaded: std.Io.Threaded,
        count: usize = 0,

        fn open(userdata: ?*anyopaque, dir: std.Io.Dir, path: []const u8, opts: std.Io.Dir.OpenFileOptions) std.Io.File.OpenError!std.Io.File {
            const file = try std.testing.io.vtable.dirOpenFile(userdata, dir, path, opts);
            const threaded: *std.Io.Threaded = @ptrCast(@alignCast(userdata.?));
            const self: *@This() = @fieldParentPtr("threaded", threaded);
            self.count += 1;
            return file;
        }

        fn create(userdata: ?*anyopaque, dir: std.Io.Dir, path: []const u8, opts: std.Io.Dir.CreateFileOptions) std.Io.File.OpenError!std.Io.File {
            const file = try std.testing.io.vtable.dirCreateFile(userdata, dir, path, opts);
            const threaded: *std.Io.Threaded = @ptrCast(@alignCast(userdata.?));
            const self: *@This() = @fieldParentPtr("threaded", threaded);
            self.count += 1;
            return file;
        }

        fn close(userdata: ?*anyopaque, handles: []const std.Io.File) void {
            const threaded: *std.Io.Threaded = @ptrCast(@alignCast(userdata.?));
            const self: *@This() = @fieldParentPtr("threaded", threaded);
            self.count -= handles.len;
            std.testing.io.vtable.fileClose(userdata, handles);
        }
    }{ .threaded = std.Io.Threaded.init(allocator, .{}) };
    defer files.threaded.deinit();
    var vtable = std.testing.io.vtable.*;
    vtable.dirOpenFile = @TypeOf(files).open;
    vtable.dirCreateFile = @TypeOf(files).create;
    vtable.fileClose = @TypeOf(files).close;
    const merge_io: std.Io = .{ .userdata = &files.threaded, .vtable = &vtable };
    {
        var merge = try repo.merge(merge_io, allocator, .{ .kind = .pick, .action = .{ .new = .{ .source = &.{.{ .oid = &commit_d }} } } }, null);
        defer merge.deinit();
        try std.testing.expect(.success == merge.result);
    }
    try std.testing.expectEqual(0, files.count);
    {
        var iter = try repo.log(io, allocator, .{});
        defer iter.deinit();
        const commit = (try iter.next(allocator)).?;
        defer commit.deinit();
        var actual: std.ArrayList(u8) = .empty;
        defer actual.deinit(allocator);
        try commit.readMessage(allocator, &actual, .limited(4096));
        try std.testing.expectEqualStrings(message, actual.items);
        try std.testing.expectEqualStrings("alice <alice@example.com> 123 +0530", commit.content.commit.metadata.author.?);
        try std.testing.expectEqualStrings("radar <radar@roark> 0 +0000", commit.content.commit.metadata.committer.?);
    }

    // make sure stuff.md does not exist
    if (repo.core.work_dir.openFile(io, "stuff.md", .{})) |*file| {
        file.close(io);
        return error.UnexpectedFile;
    } else |_| {}

    // if we try cherry-picking the same commit again, it succeeds again
    {
        var merge = try repo.merge(io, allocator, .{
            .kind = .pick,
            .action = .{ .new = .{ .source = &.{.{ .oid = &commit_d }} } },
            .commit_metadata = .{ .allow_empty = true },
        }, null);
        defer merge.deinit();
        try std.testing.expect(.success == merge.result);
    }
}

test "cherry-pick conflict" {
    try testCherryPickConflict(.git, .{ .is_test = true }, false);
    try testCherryPickConflict(.xit, .{ .is_test = true }, false);
    try testCherryPickConflict(.git, .{ .is_test = true }, true);
    try testCherryPickConflict(.xit, .{ .is_test = true }, true);
}

fn testCherryPickConflict(comptime repo_kind: rp.RepoKind, comptime repo_opts: rp.RepoOpts(repo_kind), allow_empty: bool) !void {
    const io = std.testing.io;
    const allocator = std.testing.allocator;

    // create the temp dir
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const temp_path = try temp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(temp_path);

    const work_path = try std.Io.Dir.path.join(allocator, &.{ temp_path, "repo" });
    defer allocator.free(work_path);

    {
        var repo = try rp.Repo(repo_kind, repo_opts).init(io, allocator, .{ .path = work_path });
        defer repo.deinit(io, allocator);
    }

    var repo = try rp.Repo(repo_kind, repo_opts).open(io, allocator, .{ .path = work_path });
    defer repo.deinit(io, allocator);

    // A --- B ------------ D' [master]
    //        \
    //         \
    //          D --------- E [foo]

    try addFile(repo_kind, repo_opts, &repo, io, allocator, "readme.md", "a");
    _ = try repo.commit(io, allocator, .{ .message = "a" });
    try addFile(repo_kind, repo_opts, &repo, io, allocator, "readme.md", "b");
    _ = try repo.commit(io, allocator, .{ .message = "b" });
    try repo.addBranch(io, .{ .name = "foo" });
    {
        var result = try repo.switchDir(io, allocator, .{ .target = .{ .ref = .{ .kind = .head, .name = "foo" } } });
        defer result.deinit();
    }
    try addFile(repo_kind, repo_opts, &repo, io, allocator, "readme.md", "c");
    _ = try repo.commit(io, allocator, .{ .message = "c" });
    try addFile(repo_kind, repo_opts, &repo, io, allocator, "readme.md", "d");
    const message = "d\n\nmessage body\n";
    const commit_d = try repo.commit(io, allocator, .{ .message = message, .author = "alice <alice@example.com> \t", .committer = "bob <bob@example.com> \t", .timestamp = 456 });
    try addFile(repo_kind, repo_opts, &repo, io, allocator, "readme.md", "e");
    _ = try repo.commit(io, allocator, .{ .message = "e" });
    {
        var result = try repo.switchDir(io, allocator, .{ .target = .{ .ref = .{ .kind = .head, .name = "master" } } });
        defer result.deinit();
    }
    {
        var merge = try repo.merge(io, allocator, .{ .kind = .pick, .action = .{ .new = .{ .source = &.{.{ .oid = &commit_d }} } } }, null);
        defer merge.deinit();
        try std.testing.expect(.conflict == merge.result);

        // verify readme.md has conflict markers
        const readme_md_content = try repo.core.work_dir.readFileAlloc(io, "readme.md", allocator, .limited(1024));
        defer allocator.free(readme_md_content);
        const expected_readme_md_content = try allocator.print(
            \\<<<<<<< target (master)
            \\b
            \\||||||| base ({s})
            \\c
            \\=======
            \\d
            \\>>>>>>> source ({s})
        , .{ merge.base_oid, commit_d });
        defer allocator.free(expected_readme_md_content);
        try std.testing.expectEqualStrings(expected_readme_md_content, readme_md_content);
    }

    // generate diff
    var status = try repo.status(io, allocator);
    defer status.deinit(allocator);
    var file_iter = try repo.filePairs(io, allocator, .{
        .work_dir = .{
            .conflict_diff_kind = .target,
            .status = &status,
        },
    });
    if (try file_iter.next()) |*line_iter_pair_ptr| {
        var line_iter_pair = line_iter_pair_ptr.*;
        defer line_iter_pair.deinit();
    } else {
        return error.DiffResultExpected;
    }

    // ensure cherry-pick cannot be run again while there are unresolved conflicts
    try std.testing.expectError(error.UnfinishedMergeInProgress, repo.merge(io, allocator, .{ .kind = .pick, .action = .{ .new = .{ .source = &.{.{ .oid = &@as([hash.hexLen(repo_opts.hash)]u8, @splat(0)) }} } } }, null));
    try std.testing.expectError(error.CannotContinueMergeWithUnresolvedConflicts, repo.merge(io, allocator, .{ .kind = .pick, .action = .cont }, null));

    // a failed continuation must preserve the cherry-pick state
    try addFile(repo_kind, repo_opts, &repo, io, allocator, "readme.md", "b");
    try std.testing.expectError(error.EmptyCommit, repo.merge(io, allocator, .{ .kind = .pick, .action = .cont }, null));
    const pick_head = (try repo.readRef(io, .{ .kind = .none, .name = "CHERRY_PICK_HEAD" })).?;
    try std.testing.expectEqualStrings(&commit_d, &pick_head);
    {
        const actual = try repo.core.repo_dir.readFileAlloc(io, "MERGE_MSG", allocator, .limited(4096));
        defer allocator.free(actual);
        try std.testing.expectEqualStrings(message, actual);
    }
    if (!allow_empty) try addFile(repo_kind, repo_opts, &repo, io, allocator, "readme.md", "e");

    // can't continue with .kind = merge
    try std.testing.expectError(error.OtherMergeInProgress, repo.merge(io, allocator, .{ .kind = .full, .action = .cont }, null));

    // continue cherry-pick
    {
        var merge = try repo.merge(io, allocator, .{ .kind = .pick, .action = .cont, .commit_metadata = .{ .allow_empty = allow_empty } }, null);
        defer merge.deinit();
        try std.testing.expect(.success == merge.result);
    }
    try std.testing.expectEqual(null, try repo.readRef(io, .{ .kind = .none, .name = "CHERRY_PICK_HEAD" }));
    try std.testing.expectError(error.FileNotFound, repo.core.repo_dir.access(io, "MERGE_MSG", .{}));
    {
        var iter = try repo.log(io, allocator, .{});
        defer iter.deinit();
        const commit = (try iter.next(allocator)).?;
        defer commit.deinit();
        var actual: std.ArrayList(u8) = .empty;
        defer actual.deinit(allocator);
        try commit.readMessage(allocator, &actual, .limited(4096));
        try std.testing.expectEqualStrings(message, actual.items);
        try std.testing.expectEqualStrings("alice <alice@example.com> 456 +0000", commit.content.commit.metadata.author.?);
        try std.testing.expectEqualStrings("radar <radar@roark> 0 +0000", commit.content.commit.metadata.committer.?);
    }
}

test "log" {
    try testLog(.git, .{ .is_test = true });
    try testLog(.xit, .{ .is_test = true });
}

fn testLog(comptime repo_kind: rp.RepoKind, comptime repo_opts: rp.RepoOpts(repo_kind)) !void {
    const io = std.testing.io;
    const allocator = std.testing.allocator;

    // create the temp dir
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const temp_path = try temp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(temp_path);

    const work_path = try std.Io.Dir.path.join(allocator, &.{ temp_path, "repo" });
    defer allocator.free(work_path);

    {
        var repo = try rp.Repo(repo_kind, repo_opts).init(io, allocator, .{ .path = work_path });
        defer repo.deinit(io, allocator);
    }

    var repo = try rp.Repo(repo_kind, repo_opts).open(io, allocator, .{ .path = work_path });
    defer repo.deinit(io, allocator);

    // A --- B --- C --------- G --- H [master]
    //        \               /
    //         \             /
    //          D --- E --- F [foo]

    try addFile(repo_kind, repo_opts, &repo, io, allocator, "master.md", "a");
    const commit_a = try repo.commit(io, allocator, .{ .message = "a" });
    try addFile(repo_kind, repo_opts, &repo, io, allocator, "master.md", "b");
    const commit_b = try repo.commit(io, allocator, .{ .message = "b" });
    try repo.addBranch(io, .{ .name = "foo" });
    {
        var result = try repo.switchDir(io, allocator, .{ .target = .{ .ref = .{ .kind = .head, .name = "foo" } } });
        defer result.deinit();
    }
    try addFile(repo_kind, repo_opts, &repo, io, allocator, "foo.md", "d");
    const commit_d = try repo.commit(io, allocator, .{ .message = "d" });
    {
        var result = try repo.switchDir(io, allocator, .{ .target = .{ .ref = .{ .kind = .head, .name = "master" } } });
        defer result.deinit();
    }
    try addFile(repo_kind, repo_opts, &repo, io, allocator, "master.md", "c");
    const commit_c = try repo.commit(io, allocator, .{ .message = "c" });
    {
        var result = try repo.switchDir(io, allocator, .{ .target = .{ .ref = .{ .kind = .head, .name = "foo" } } });
        defer result.deinit();
    }
    try addFile(repo_kind, repo_opts, &repo, io, allocator, "foo.md", "e");
    const commit_e = try repo.commit(io, allocator, .{ .message = "e" });
    try addFile(repo_kind, repo_opts, &repo, io, allocator, "foo.md", "f");
    const commit_f = try repo.commit(io, allocator, .{ .message = "f" });
    {
        var result = try repo.switchDir(io, allocator, .{ .target = .{ .ref = .{ .kind = .head, .name = "master" } } });
        defer result.deinit();
    }
    const commit_g = blk: {
        var merge = try repo.merge(io, allocator, .{ .kind = .full, .action = .{ .new = .{ .source = &.{.{ .ref = .{ .kind = .head, .name = "foo" } }} } } }, null);
        defer merge.deinit();
        try std.testing.expect(.success == merge.result);
        break :blk merge.result.success.oid;
    };
    try addFile(repo_kind, repo_opts, &repo, io, allocator, "master.md", "h");
    const commit_h = try repo.commit(io, allocator, .{ .message = "h" });

    // put oids in a set
    var oid_set: std.array_hash_map.String(void) = .empty;
    defer oid_set.deinit(allocator);
    try oid_set.put(allocator, &commit_a, {});
    try oid_set.put(allocator, &commit_b, {});
    try oid_set.put(allocator, &commit_c, {});
    try oid_set.put(allocator, &commit_d, {});
    try oid_set.put(allocator, &commit_e, {});
    try oid_set.put(allocator, &commit_f, {});
    try oid_set.put(allocator, &commit_g, {});
    try oid_set.put(allocator, &commit_h, {});

    // assert that all commits have been found in the log
    // and they aren't repeated
    {
        var commit_iter = try repo.log(io, allocator, .{});
        defer commit_iter.deinit();
        while (try commit_iter.next(allocator)) |commit_object| {
            defer commit_object.deinit();
            try std.testing.expect(oid_set.contains(&commit_object.oid));
            _ = oid_set.swapRemove(&commit_object.oid);
        }
        try std.testing.expectEqual(0, oid_set.count());
    }

    try oid_set.put(allocator, &commit_c, {});
    try oid_set.put(allocator, &commit_d, {});
    try oid_set.put(allocator, &commit_e, {});
    try oid_set.put(allocator, &commit_f, {});
    try oid_set.put(allocator, &commit_g, {});

    // assert that only some commits have been found in the log
    // and they aren't repeated
    {
        var commit_iter = try repo.log(io, allocator, .{ .start_oids = &.{commit_g} });
        defer commit_iter.deinit();
        try commit_iter.exclude(&commit_b);
        while (try commit_iter.next(allocator)) |commit_object| {
            defer commit_object.deinit();
            try std.testing.expect(oid_set.contains(&commit_object.oid));
            _ = oid_set.swapRemove(&commit_object.oid);
        }
        try std.testing.expectEqual(0, oid_set.count());
    }

    // iterate over all objects
    {
        var count: usize = 0;
        var moment = try repo.core.latestMoment();
        const state = rp.Repo(repo_kind, repo_opts).State(.read_only){ .core = &repo.core, .extra = .{ .moment = &moment } };
        var obj_iter = try obj.ObjectIterator(repo_kind, repo_opts).init(state, io, allocator, .{ .kind = .all });
        defer obj_iter.deinit();
        try obj_iter.include(&commit_g);
        while (try obj_iter.next(allocator)) |object| {
            defer object.deinit();
            count += 1;
        }
        try std.testing.expectEqual(20, count);
    }
}

test "chunks are stored and deduplicated in the repo db" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    const repo_opts = rp.RepoOpts(.xit){ .is_test = true };

    // create the temp dir
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const temp_path = try temp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(temp_path);

    const work_path = try std.Io.Dir.path.join(allocator, &.{ temp_path, "repo" });
    defer allocator.free(work_path);

    var repo = try rp.Repo(.xit, repo_opts).init(io, allocator, .{ .path = work_path });
    defer repo.deinit(io, allocator);

    // A unified repo has no separate chunks entry.
    {
        var xit_dir = try temp.dir.openDir(io, "repo/.xit", .{});
        defer xit_dir.close(io);
        try std.testing.expectError(error.FileNotFound, xit_dir.access(io, "chunks", .{}));
    }

    // Random content cannot be compressed and makes file growth reflect
    // whether the second object reused the first object's chunks.
    const content = try allocator.alloc(u8, 200_000);
    defer allocator.free(content);
    var prng = std.Random.DefaultPrng.init(42);
    prng.random().bytes(content);

    try addFile(.xit, repo_opts, &repo, io, allocator, "data.bin", content);
    _ = try repo.commit(io, allocator, .{ .message = "a" });
    const size_before = try repo.core.db_file.length(io);

    try addFile(.xit, repo_opts, &repo, io, allocator, "same.bin", content);
    _ = try repo.commit(io, allocator, .{ .message = "b" });
    const size_after = try repo.core.db_file.length(io);

    try std.testing.expect(size_after - size_before < content.len / 10);

    try repo.core.work_dir.deleteFile(io, "same.bin");
    try repo.restore(io, allocator, "same.bin");
    const actual = try repo.core.work_dir.readFileAlloc(io, "same.bin", allocator, .limited(content.len * 2));
    defer allocator.free(actual);
    try std.testing.expectEqualSlices(u8, content, actual);
}

test "merge dry run" {
    // git with diff3 merging
    try testMergeDryRun(.git, .diff3, .clean, false);
    try testMergeDryRun(.git, .diff3, .clean, true);
    try testMergeDryRun(.git, .diff3, .conflict, false);
    try testMergeDryRun(.git, .diff3, .conflict, true);
    try testMergeDryRun(.git, .diff3, .fast_forward, false);
    try testMergeDryRun(.git, .diff3, .fast_forward, true);
    try testMergeDryRun(.git, .diff3, .nothing, false);
    try testMergeDryRun(.git, .diff3, .nothing, true);
    try testMergeDryRun(.git, .diff3, .empty, true);
    // xit with diff3 merging
    try testMergeDryRun(.xit, .diff3, .clean, false);
    try testMergeDryRun(.xit, .diff3, .clean, true);
    try testMergeDryRun(.xit, .diff3, .conflict, false);
    try testMergeDryRun(.xit, .diff3, .conflict, true);
    try testMergeDryRun(.xit, .diff3, .fast_forward, false);
    try testMergeDryRun(.xit, .diff3, .fast_forward, true);
    try testMergeDryRun(.xit, .diff3, .nothing, false);
    try testMergeDryRun(.xit, .diff3, .nothing, true);
    try testMergeDryRun(.xit, .diff3, .empty, true);
    // xit with patch merging
    try testMergeDryRun(.xit, .patch, .clean, false);
    try testMergeDryRun(.xit, .patch, .clean, true);
    try testMergeDryRun(.xit, .patch, .conflict, false);
    try testMergeDryRun(.xit, .patch, .conflict, true);
    try testMergeDryRun(.xit, .patch, .fast_forward, false);
    try testMergeDryRun(.xit, .patch, .fast_forward, true);
    try testMergeDryRun(.xit, .patch, .nothing, false);
    try testMergeDryRun(.xit, .patch, .nothing, true);
    try testMergeDryRun(.xit, .patch, .empty, true);
}

fn testMergeDryRun(
    comptime kind: rp.RepoKind,
    algo: mrg.MergeAlgorithm,
    case: enum { clean, conflict, fast_forward, nothing, empty },
    at_ref: bool,
) !void {
    const opts: rp.RepoOpts(kind) = .{ .is_test = true };
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const path = try temp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(path);
    var repo = try rp.Repo(kind, opts).init(io, allocator, .{ .path = path });
    defer repo.deinit(io, allocator);
    try addFile(kind, opts, &repo, io, allocator, "f", "one\ntwo\nthree\n");
    const base = try repo.commit(io, allocator, .{ .message = "base" });
    try addFile(kind, opts, &repo, io, allocator, "f", "one\ntwo\nsource\n");
    const source = try repo.commit(io, allocator, .{ .message = "source" });
    {
        var switched = try repo.resetDir(io, allocator, .{ .target = .{ .oid = &base } });
        defer switched.deinit();
    }
    switch (case) {
        .clean, .conflict => {
            try addFile(kind, opts, &repo, io, allocator, "f", if (case == .clean) "target\ntwo\nthree\n" else "one\ntwo\ntarget\n");
            _ = try repo.commit(io, allocator, .{ .message = "target" });
        },
        .nothing => {
            var switched = try repo.resetDir(io, allocator, .{ .target = .{ .oid = &source } });
            defer switched.deinit();
        },
        .empty, .fast_forward => {},
    }
    const target: ?rf.Ref = if (at_ref) .{ .kind = .head, .name = if (case == .empty) "empty" else "master" } else null;
    const head_before = try repo.readRef(io, .{ .kind = .head, .name = "master" });
    const file_before = try repo.core.work_dir.readFileAlloc(io, "f", allocator, .limited(4096));
    defer allocator.free(file_before);
    const index_before = if (kind == .git) try repo.core.repo_dir.readFileAlloc(io, "index", allocator, .limited(65536)) else &.{};
    defer if (kind == .git) allocator.free(index_before);
    const moment_before = if (kind == .xit) (try (try repo.core.latestMoment()).cursor.slot()).value else 0;
    var input: mrg.MergeInput(opts.hash) = .{
        .kind = .full,
        .action = .{ .new = .{ .source = &.{.{ .oid = &source }}, .algo = algo } },
        .dry_run = true,
    };
    var preview = if (target) |ref| try repo.mergeAtRef(io, allocator, input, ref, null) else try repo.merge(io, allocator, input, null);
    defer preview.deinit();
    try std.testing.expectEqual(head_before, try repo.readRef(io, .{ .kind = .head, .name = "master" }));
    if (case == .empty) try std.testing.expectEqual(null, try repo.readRef(io, target.?));
    const file_after = try repo.core.work_dir.readFileAlloc(io, "f", allocator, .limited(4096));
    defer allocator.free(file_after);
    try std.testing.expectEqualStrings(file_before, file_after);
    if (kind == .git) {
        const index_after = try repo.core.repo_dir.readFileAlloc(io, "index", allocator, .limited(65536));
        defer allocator.free(index_after);
        try std.testing.expectEqualSlices(u8, index_before, index_after);
    } else {
        try std.testing.expectEqual(moment_before, (try (try repo.core.latestMoment()).cursor.slot()).value);
    }
    for ([_][]const u8{ "MERGE_HEAD", "CHERRY_PICK_HEAD" }) |name| {
        try std.testing.expectEqual(null, try repo.readRef(io, .{ .kind = .none, .name = name }));
    }
    try std.testing.expectError(error.FileNotFound, repo.core.repo_dir.access(io, "MERGE_MSG", .{}));
    const expected: std.meta.Tag(@TypeOf(preview.result)) = switch (case) {
        .clean => .clean,
        .conflict => .conflict,
        .fast_forward, .empty => .fast_forward,
        .nothing => .nothing,
    };
    try std.testing.expectEqual(expected, std.meta.activeTag(preview.result));
    input.dry_run = false;
    var actual = if (target) |ref| try repo.mergeAtRef(io, allocator, input, ref, null) else try repo.merge(io, allocator, input, null);
    defer actual.deinit();
    try std.testing.expectEqual(if (expected == .clean) .success else expected, std.meta.activeTag(actual.result));
    if (case == .conflict and !at_ref) {
        try addFile(kind, opts, &repo, io, allocator, "f", "resolved\n");
        var continued = try repo.merge(io, allocator, .{ .kind = .full, .action = .cont, .dry_run = true }, null);
        defer continued.deinit();
        try std.testing.expect(continued.result == .clean);
        try std.testing.expectEqual(head_before, try repo.readRef(io, .{ .kind = .head, .name = "master" }));
        try std.testing.expectEqual(source, (try repo.readRef(io, .{ .kind = .none, .name = "MERGE_HEAD" })).?);
        try repo.core.repo_dir.access(io, "MERGE_MSG", .{});
    }
}

test "inline and chunked objects" {
    // an empty object is stored inline with an empty chunk
    try testObjectStorage(0, true, false);
    try testObjectStorage(1, true, false);
    // anything up to the minimum chunk size is a single chunk
    try testObjectStorage(4096, true, false);
    try testObjectStorage(200_000, false, false);
    // a gc moves every record in the db
    try testObjectStorage(0, true, true);
    try testObjectStorage(1, true, true);
    try testObjectStorage(4096, true, true);
    try testObjectStorage(200_000, false, true);
}

fn testObjectStorage(size: usize, expect_inline: bool, collect: bool) !void {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    const opts: rp.RepoOpts(.xit) = .{ .is_test = true };
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const temp_path = try temp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(temp_path);
    const work_path = try std.Io.Dir.path.join(allocator, &.{ temp_path, "repo" });
    defer allocator.free(work_path);
    var repo = try rp.Repo(.xit, opts).init(io, allocator, .{ .path = work_path });
    defer repo.deinit(io, allocator);

    // random content can't be compressed, so both record kinds get exercised along with text
    const content = try allocator.alloc(u8, size);
    defer allocator.free(content);
    var prng = std.Random.DefaultPrng.init(size);
    prng.random().bytes(content);
    try addFile(.xit, opts, &repo, io, allocator, "random", content);
    try addFile(.xit, opts, &repo, io, allocator, "text", "some text that compresses, some text that compresses\n");
    _ = try repo.commit(io, allocator, .{ .message = "commit" });

    if (collect) _ = try repo.garbageCollect(io, allocator, .{}, null);
    var moment = try repo.core.latestMoment();
    const state = rp.Repo(.xit, opts).State(.read_only){ .core = &repo.core, .extra = .{ .moment = &moment } };
    var index = try idx.Index(.xit, opts).init(state, io, allocator);
    defer index.deinit();
    const entry = (index.entries.get("random") orelse return error.EntryNotFound)[0] orelse return error.EntryNotFound;

    const value_cursor = (try moment.cursor.readPath(void, &.{
        .{ .hash_map_get = .{ .value = hash.hashInt(opts.hash, "object-id->content") } },
        .{ .hash_map_get = .{ .value = hash.bytesToInt(opts.hash, &entry.oid) } },
    })).?;
    try std.testing.expectEqual(expect_inline, (try value_cursor.slot()).full);

    var reader = try obj.ObjectReader(.xit, opts).init(state, io, allocator, &std.fmt.bytesToHex(entry.oid, .lower));
    defer reader.deinit();
    try std.testing.expectEqual(size, reader.header().size);
    const actual = try reader.interface.allocRemaining(allocator, .unlimited);
    defer allocator.free(actual);
    try std.testing.expectEqualSlices(u8, content, actual);

    // seeking into the middle works for both forms
    if (size > 1) {
        try reader.seekTo(size / 2);
        try std.testing.expectEqual(content[size / 2], try reader.interface.takeByte());
    }
}

test "shared chunks survive gc" {
    // two objects share chunks, and each is the one kept in one case. which
    // of them comes first in the object map depends only on their ids, so a
    // live object comes before the dead one in one case and after it in the
    // other.
    try testSharedChunks(true);
    try testSharedChunks(false);
}

fn testSharedChunks(keep_prefix: bool) !void {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    const opts: rp.RepoOpts(.xit) = .{ .is_test = true };
    const DB = rp.Repo(.xit, opts).DB;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const temp_path = try temp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(temp_path);
    const work_path = try std.Io.Dir.path.join(allocator, &.{ temp_path, "repo" });
    defer allocator.free(work_path);
    var repo = try rp.Repo(.xit, opts).init(io, allocator, .{ .path = work_path });
    defer repo.deinit(io, allocator);

    // one object begins with the other's bytes, so they share chunks
    const content = try allocator.alloc(u8, 300_000);
    defer allocator.free(content);
    var prng = std.Random.DefaultPrng.init(300_000);
    prng.random().bytes(content);
    const kept = if (keep_prefix) content[0..200_000] else content;
    const dead = if (keep_prefix) content else content[0..200_000];

    // the dead object's commit is reset away. the entries stored before it
    // was added are the ones gc must keep.
    try addFile(.xit, opts, &repo, io, allocator, "file", kept);
    const kept_commit = try repo.commit(io, allocator, .{ .message = "kept" });
    var moment = try repo.core.latestMoment();
    const kept_entries = try (try DB.CountedHashMap(.read_only).init((try moment.getCursor(hash.hashInt(opts.hash, "chunk-hash->segment-offset"))).?)).count();
    try addFile(.xit, opts, &repo, io, allocator, "file", dead);
    _ = try repo.commit(io, allocator, .{ .message = "dead" });
    var reset = try repo.resetDir(io, allocator, .{ .target = .{ .oid = &kept_commit } });
    defer reset.deinit();

    // the dead object's own chunks go, but the ones it shared must stay. the
    // segment had dead space, so the kept records were copied into the next
    // one and it was deleted, and the kept object reads from the copies.
    _ = try repo.garbageCollect(io, allocator, .{}, null);
    try std.testing.expectError(error.FileNotFound, repo.core.repo_dir.access(io, "segments/0", .{}));
    moment = try repo.core.latestMoment();
    try std.testing.expectEqual(kept_entries, try (try DB.CountedHashMap(.read_only).init((try moment.getCursor(hash.hashInt(opts.hash, "chunk-hash->segment-offset"))).?)).count());
    try expectRecordBytesCounted(opts, &repo, io, allocator);
    try repo.core.work_dir.deleteFile(io, "file");
    try repo.restore(io, allocator, "file");
    const actual = try repo.core.work_dir.readFileAlloc(io, "file", allocator, .limited(content.len * 2));
    defer allocator.free(actual);
    try std.testing.expectEqualSlices(u8, kept, actual);

    // with nothing dead, a gc leaves the segments as they are. it only ever
    // appends when rewriting, which would have started the next segment.
    _ = try repo.garbageCollect(io, allocator, .{}, null);
    try std.testing.expectError(error.FileNotFound, repo.core.repo_dir.access(io, "segments/2", .{}));
}

test "segment chunks survive undo and a failed transaction" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    const opts: rp.RepoOpts(.xit) = .{ .is_test = true };
    const DB = rp.Repo(.xit, opts).DB;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const temp_path = try temp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(temp_path);
    const work_path = try std.Io.Dir.path.join(allocator, &.{ temp_path, "repo" });
    defer allocator.free(work_path);
    var repo = try rp.Repo(.xit, opts).init(io, allocator, .{ .path = work_path });
    defer repo.deinit(io, allocator);

    // four unrelated multi-chunk blobs, so none shares a chunk with another
    const content = try allocator.alloc(u8, 800_000);
    defer allocator.free(content);
    var prng = std.Random.DefaultPrng.init(600_000);
    prng.random().bytes(content);
    const undone = content[0..200_000];
    const failed = content[200_000..400_000];
    const kept = content[400_000..600_000];
    const reopened_content = content[600_000..];

    const add_index = try (try DB.ArrayList(.read_only).init(repo.core.db.rootCursor().readOnly())).count();
    try addFile(.xit, opts, &repo, io, allocator, "undone", undone);
    _ = try repo.commit(io, allocator, .{ .message = "undone" });
    const commit_index = add_index + 1;
    try expectRecordBytesCounted(opts, &repo, io, allocator);

    // a transaction that fails after appending its chunks leaves them in the
    // segment as dead space, which no later write may touch
    const Ctx = struct {
        core: *rp.Repo(.xit, opts).Core,
        io: std.Io,
        allocator: std.mem.Allocator,
        content: []const u8,

        pub fn run(ctx: @This(), cursor: *DB.Cursor(.read_write)) !void {
            var moment = try DB.HashMap(.read_write).init(cursor.*);
            const state = rp.Repo(.xit, opts).State(.read_write){ .core = ctx.core, .extra = .{ .moment = &moment } };
            var reader = std.Io.Reader.fixed(ctx.content);
            var oid: [hash.byteLen(opts.hash)]u8 = undefined;
            try obj.writeObject(.xit, opts, state, ctx.io, ctx.allocator, &reader, .{ .kind = .blob, .size = ctx.content.len }, &oid);
            return error.Cancelled;
        }
    };
    const history = try DB.ArrayList(.read_write).init(repo.core.db.rootCursor());
    try std.testing.expectError(error.Cancelled, history.appendContext(
        .{ .slot = try history.getSlot(-1) },
        Ctx{ .core = &repo.core, .io = io, .allocator = allocator, .content = failed },
    ));
    const segment_before = try repo.core.repo_dir.readFileAlloc(io, "segments/0", allocator, .limited(content.len * 2));
    defer allocator.free(segment_before);

    // one that failed after starting the next segment leaves a segment that
    // the db never names, which is then the one to append to
    const dead = "dead space";
    try repo.core.repo_dir.writeFile(io, .{ .sub_path = "segments/1", .data = dead });

    // undoing the add goes back to a moment before any chunk was stored, but
    // the next write must still append after all of them
    try repo.undo(io, add_index);
    try addFile(.xit, opts, &repo, io, allocator, "kept", kept);
    _ = try repo.commit(io, allocator, .{ .message = "kept" });
    try expectRecordBytesCounted(opts, &repo, io, allocator);
    const segment_after = try repo.core.repo_dir.readFileAlloc(io, "segments/0", allocator, .limited(content.len * 2));
    defer allocator.free(segment_after);
    try std.testing.expectEqualSlices(u8, segment_before, segment_after);
    const next_segment = try repo.core.repo_dir.readFileAlloc(io, "segments/1", allocator, .limited(content.len * 2));
    defer allocator.free(next_segment);
    try std.testing.expect(next_segment.len > dead.len);
    try std.testing.expectEqualStrings(dead, next_segment[0..dead.len]);
    try repo.core.work_dir.deleteFile(io, "kept");
    try repo.restore(io, allocator, "kept");
    const kept_actual = try repo.core.work_dir.readFileAlloc(io, "kept", allocator, .limited(kept.len * 2));
    defer allocator.free(kept_actual);
    try std.testing.expectEqualSlices(u8, kept, kept_actual);

    // restoring the undone commit's moment reads its chunks back intact
    try repo.undo(io, commit_index + 1);
    try repo.core.work_dir.deleteFile(io, "undone");
    try repo.restore(io, allocator, "undone");
    const undone_actual = try repo.core.work_dir.readFileAlloc(io, "undone", allocator, .limited(undone.len * 2));
    defer allocator.free(undone_actual);
    try std.testing.expectEqualSlices(u8, undone, undone_actual);

    // a freshly opened repo lists the segments to find the highest-numbered
    // one, which may follow a gap, and ignores names that aren't numbers
    try repo.core.repo_dir.writeFile(io, .{ .sub_path = "segments/3", .data = dead });
    try repo.core.repo_dir.writeFile(io, .{ .sub_path = "segments/notes", .data = dead });
    var reopened = try rp.Repo(.xit, opts).open(io, allocator, .{ .path = work_path });
    defer reopened.deinit(io, allocator);
    try addFile(.xit, opts, &reopened, io, allocator, "reopened", reopened_content);
    const next_segment_after = try repo.core.repo_dir.readFileAlloc(io, "segments/1", allocator, .limited(content.len * 2));
    defer allocator.free(next_segment_after);
    try std.testing.expectEqualSlices(u8, next_segment, next_segment_after);
    const last_segment = try repo.core.repo_dir.readFileAlloc(io, "segments/3", allocator, .limited(content.len * 2));
    defer allocator.free(last_segment);
    try std.testing.expect(last_segment.len > dead.len);
    try std.testing.expectEqualStrings(dead, last_segment[0..dead.len]);

    // gc keeps the counts right too, even when the reopened repo keeps it
    // from deleting the old segments
    _ = try repo.garbageCollect(io, allocator, .{}, null);
    try expectRecordBytesCounted(opts, &repo, io, allocator);
}

// temporary old chunk layout support
test "an object in the old layout is stored anew when written again" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    const opts: rp.RepoOpts(.xit) = .{ .is_test = true };
    const DB = rp.Repo(.xit, opts).DB;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const temp_path = try temp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(temp_path);
    const work_path = try std.Io.Dir.path.join(allocator, &.{ temp_path, "repo" });
    defer allocator.free(work_path);
    const source_path = try std.Io.Dir.path.join(allocator, &.{ temp_path, "source" });
    defer allocator.free(source_path);
    var repo = try rp.Repo(.xit, opts).init(io, allocator, .{ .path = work_path });
    defer repo.deinit(io, allocator);
    var source = try rp.Repo(.xit, opts).init(io, allocator, .{ .path = source_path });
    defer source.deinit(io, allocator);

    const content = try allocator.alloc(u8, 200_000);
    defer allocator.free(content);
    var prng = std.Random.DefaultPrng.init(700_000);
    prng.random().bytes(content);

    // the object is in the old layout, so no segment entry names its records
    try addFile(.xit, opts, &source, io, allocator, "file", content);
    var oid: [1][hash.byteLen(opts.hash)]u8 = undefined;
    try writeOldLayout(opts, &repo, io, allocator, opts, &source, &.{"file"}, &oid);
    try expectObjectContent(opts, &repo, io, allocator, &oid[0], .array_list, content);

    // adding it again moves it out of the old layout
    try addFile(.xit, opts, &repo, io, allocator, "file", content);
    try expectObjectContent(opts, &repo, io, allocator, &oid[0], .bytes, content);

    // so once it is dead, gc finds its chunks dead too
    try addFile(.xit, opts, &repo, io, allocator, "file", "small");
    _ = try repo.garbageCollect(io, allocator, .{}, null);
    const moment = try repo.core.latestMoment();
    try std.testing.expectEqual(0, try (try DB.CountedHashMap(.read_only).init((try moment.getCursor(hash.hashInt(opts.hash, "chunk-hash->segment-offset"))).?)).count());
    try std.testing.expectEqual(null, try moment.getCursor(hash.hashInt(opts.hash, "chunk-hash->record")));
    try std.testing.expectError(error.FileNotFound, repo.core.repo_dir.access(io, "segments/0", .{}));
}

// temporary old chunk layout support
test "gc stores every live object in the old layout anew" {
    const chunk = @import("../chunk.zig");
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    const opts: rp.RepoOpts(.xit) = .{ .is_test = true };
    const source_opts: rp.RepoOpts(.xit) = .{ .is_test = true, .extra = .{ .compress_chunks = false } };
    const DB = rp.Repo(.xit, opts).DB;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const temp_path = try temp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(temp_path);
    const work_path = try std.Io.Dir.path.join(allocator, &.{ temp_path, "repo" });
    defer allocator.free(work_path);
    const source_path = try std.Io.Dir.path.join(allocator, &.{ temp_path, "source" });
    defer allocator.free(source_path);
    var repo = try rp.Repo(.xit, opts).init(io, allocator, .{ .path = work_path });
    defer repo.deinit(io, allocator);
    var source = try rp.Repo(.xit, source_opts).init(io, allocator, .{ .path = source_path });
    defer source.deinit(io, allocator);

    // the source stores records of compressible content uncompressed, so one
    // compressed again would differ. one object begins with the other's
    // bytes, so they share chunks, and the empty object is old too.
    const content = try allocator.alloc(u8, 300_000);
    defer allocator.free(content);
    var prng = std.Random.DefaultPrng.init(800_000);
    prng.random().bytes(content);
    for (content) |*byte| byte.* = 'a' + byte.* % 16;
    try addFile(.xit, source_opts, &source, io, allocator, "prefix", content[0..200_000]);
    try addFile(.xit, source_opts, &source, io, allocator, "whole", content);
    try addFile(.xit, source_opts, &source, io, allocator, "empty", "");
    var oids: [3][hash.byteLen(opts.hash)]u8 = undefined;
    try writeOldLayout(opts, &repo, io, allocator, source_opts, &source, &.{ "prefix", "whole", "empty" }, &oids);
    const roots = [_][hash.hexLen(opts.hash)]u8{ std.fmt.bytesToHex(oids[0], .lower), std.fmt.bytesToHex(oids[1], .lower), std.fmt.bytesToHex(oids[2], .lower) };

    _ = try repo.garbageCollect(io, allocator, .{ .extra_roots = &roots }, null);
    try expectObjectContent(opts, &repo, io, allocator, &oids[0], .bytes, content[0..200_000]);
    try expectObjectContent(opts, &repo, io, allocator, &oids[1], .bytes, content);
    try expectObjectContent(opts, &repo, io, allocator, &oids[2], .bytes, "");
    const moment = try repo.core.latestMoment();
    try std.testing.expectEqual(null, try moment.getCursor(hash.hashInt(opts.hash, "chunk-hash->record")));

    // each record was copied as it is, and once, so the segment has no dead
    // space and wasn't rewritten
    try expectRecordBytesCounted(opts, &repo, io, allocator);
    try std.testing.expectError(error.FileNotFound, repo.core.repo_dir.access(io, "segments/1", .{}));
    {
        var source_moment = try source.core.latestMoment();
        const source_map = try DB.CountedHashMap(.read_only).init((try source_moment.getCursor(hash.hashInt(opts.hash, "chunk-hash->segment-offset"))).?);
        const map = try DB.CountedHashMap(.read_only).init((try moment.getCursor(hash.hashInt(opts.hash, "chunk-hash->segment-offset"))).?);
        try std.testing.expectEqual(try source_map.count(), try map.count());
        const buffers = try allocator.alloc([chunk.max_record_len]u8, 2);
        defer allocator.free(buffers);
        var iter = try source_map.iterator();
        while (try iter.next()) |*entry_cursor| {
            const kv_pair = try entry_cursor.readKeyValuePair();
            const expected, _ = try chunk.readSegmentRecord(opts, &source.core.segment_files, io, source.core.repo_dir, try kv_pair.value_cursor.readUint(), &buffers[0]);
            const actual, _ = try chunk.readSegmentRecord(opts, &repo.core.segment_files, io, repo.core.repo_dir, try (try map.getCursor(kv_pair.hash)).?.readUint(), &buffers[1]);
            try std.testing.expectEqualSlices(u8, expected, actual);
        }
    }

    // a second gc finds nothing to convert, so the segments stay as they are
    const segments = try chunk.listSegments(io, allocator, repo.core.repo_dir);
    defer allocator.free(segments);
    _ = try repo.garbageCollect(io, allocator, .{ .extra_roots = &roots }, null);
    const segments_after = try chunk.listSegments(io, allocator, repo.core.repo_dir);
    defer allocator.free(segments_after);
    try std.testing.expectEqualSlices(chunk.Segment, segments, segments_after);
    try expectObjectContent(opts, &repo, io, allocator, &oids[1], .bytes, content);
}

// temporary old chunk layout support: adds a moment to `repo` in which each
// path's object in the source repo's index is in the old layout, built from
// the source's records, and puts its oid in `oids`
fn writeOldLayout(
    comptime opts: rp.RepoOpts(.xit),
    repo: *rp.Repo(.xit, opts),
    io: std.Io,
    allocator: std.mem.Allocator,
    comptime source_opts: rp.RepoOpts(.xit),
    source: *rp.Repo(.xit, source_opts),
    paths: []const []const u8,
    oids: [][hash.byteLen(opts.hash)]u8,
) !void {
    const chunk = @import("../chunk.zig");
    const DB = rp.Repo(.xit, opts).DB;
    var source_moment = try source.core.latestMoment();
    {
        const state = rp.Repo(.xit, source_opts).State(.read_only){ .core = &source.core, .extra = .{ .moment = &source_moment } };
        var index = try idx.Index(.xit, source_opts).init(state, io, allocator);
        defer index.deinit();
        for (paths, oids) |path, *oid| oid.* = ((index.entries.get(path) orelse return error.EntryNotFound)[0] orelse return error.EntryNotFound).oid;
    }

    const Ctx = struct {
        source_core: *rp.Repo(.xit, source_opts).Core,
        io: std.Io,
        allocator: std.mem.Allocator,
        source_moment: DB.HashMap(.read_only),
        oids: []const [hash.byteLen(opts.hash)]u8,

        pub fn run(ctx: @This(), cursor: *DB.Cursor(.read_write)) !void {
            const moment = try DB.HashMap(.read_write).init(cursor.*);
            const locations = try DB.CountedHashMap(.read_only).init((try ctx.source_moment.getCursor(hash.hashInt(opts.hash, "chunk-hash->segment-offset"))).?);
            const records = try DB.CountedHashMap(.read_write).init(try moment.putCursor(hash.hashInt(opts.hash, "chunk-hash->record")));
            const objects = try DB.CountedHashMap(.read_write).init(try moment.putCursor(hash.hashInt(opts.hash, "object-id->content")));
            const buffer = try ctx.allocator.create([chunk.max_record_len]u8);
            defer ctx.allocator.destroy(buffer);
            for (ctx.oids) |*oid| {
                const oid_int = hash.bytesToInt(opts.hash, oid);
                const value = (try ctx.source_moment.cursor.readPath(void, &.{
                    .{ .hash_map_get = .{ .value = hash.hashInt(opts.hash, "object-id->content") } },
                    .{ .hash_map_get = .{ .value = oid_int } },
                })).?;
                const stored = try value.readBytesAlloc(ctx.allocator, null);
                defer ctx.allocator.free(stored);
                // the old layout kept the empty object, which is now inline, as a list with no chunks
                const entries = if ((try value.slot()).full) stored[0..0] else stored;
                var old_entries = std.Io.Writer.Allocating.init(ctx.allocator);
                defer old_entries.deinit();
                var slots: std.ArrayList(@import("xitdb").Slot) = .empty;
                defer slots.deinit(ctx.allocator);
                var entry_reader = std.Io.Reader.fixed(entries);
                while (entry_reader.bufferedLen() > 0) {
                    const key = hash.bytesToInt(opts.hash, (try entry_reader.takeArray(32))[0..comptime hash.byteLen(opts.hash)]);
                    const location = try (try locations.getCursor(key)).?.readUint();
                    const record, _ = try chunk.readSegmentRecord(opts, &ctx.source_core.segment_files, ctx.io, ctx.source_core.repo_dir, location, buffer);
                    // a shared chunk's record is stored once, as the old writer did
                    var record_cursor = try records.putCursor(key);
                    if ((try record_cursor.slot()).tag == .none) try record_cursor.write(.{ .bytes = record[@sizeOf(u32)..] });
                    try slots.append(ctx.allocator, try record_cursor.slot());
                    try old_entries.writer.writeInt(u32, @intCast(record.len - @sizeOf(u32)), .big);
                    try old_entries.writer.writeInt(u64, try entry_reader.takeInt(u64, .big), .big);
                }
                try objects.putKey(oid_int, .{ .bytes = "blob" });
                const list = try DB.ArrayList(.read_write).init(try objects.putCursor(oid_int));
                try list.append(.{ .bytes = old_entries.written() });
                for (slots.items) |slot| try list.append(.{ .slot = slot });
            }
        }
    };
    const history = try DB.ArrayList(.read_write).init(repo.core.db.rootCursor());
    try history.appendContext(
        .{ .slot = try history.getSlot(-1) },
        Ctx{ .source_core = &source.core, .io = io, .allocator = allocator, .source_moment = source_moment, .oids = oids },
    );
}

// the object's value has the tag `tag`, and it reads back as `content`
fn expectObjectContent(
    comptime opts: rp.RepoOpts(.xit),
    repo: *rp.Repo(.xit, opts),
    io: std.Io,
    allocator: std.mem.Allocator,
    oid: *const [hash.byteLen(opts.hash)]u8,
    tag: @import("xitdb").Tag,
    content: []const u8,
) !void {
    var moment = try repo.core.latestMoment();
    const value_cursor = (try moment.cursor.readPath(void, &.{
        .{ .hash_map_get = .{ .value = hash.hashInt(opts.hash, "object-id->content") } },
        .{ .hash_map_get = .{ .value = hash.bytesToInt(opts.hash, oid) } },
    })).?;
    try std.testing.expectEqual(tag, (try value_cursor.slot()).tag);
    const state = rp.Repo(.xit, opts).State(.read_only){ .core = &repo.core, .extra = .{ .moment = &moment } };
    var reader = try obj.ObjectReader(.xit, opts).init(state, io, allocator, &std.fmt.bytesToHex(oid.*, .lower));
    defer reader.deinit();
    const actual = try reader.interface.allocRemaining(allocator, .unlimited);
    defer allocator.free(actual);
    try std.testing.expectEqualSlices(u8, content, actual);
}

// every segment's count is the bytes of the records the map names in it
fn expectRecordBytesCounted(comptime opts: rp.RepoOpts(.xit), repo: *rp.Repo(.xit, opts), io: std.Io, allocator: std.mem.Allocator) !void {
    const chunk = @import("../chunk.zig");
    const DB = rp.Repo(.xit, opts).DB;
    var moment = try repo.core.latestMoment();
    var sums: std.AutoArrayHashMapUnmanaged(u32, u64) = .empty;
    defer sums.deinit(allocator);
    var entries = try (try DB.CountedHashMap(.read_only).init((try moment.getCursor(hash.hashInt(opts.hash, "chunk-hash->segment-offset"))).?)).iterator();
    while (try entries.next()) |*entry_cursor| {
        const location = try (try entry_cursor.readKeyValuePair()).value_cursor.readUint();
        const sum = try sums.getOrPutValue(allocator, @intCast(location >> 32), 0);
        sum.value_ptr.* += try chunk.segmentRecordLength(&repo.core.segment_files, io, repo.core.repo_dir, location);
    }
    var counts = try (try DB.HashMap(.read_only).init((try moment.getCursor(hash.hashInt(opts.hash, "segment->record-bytes"))).?)).iterator();
    while (try counts.next()) |*entry_cursor| {
        const kv_pair = try entry_cursor.readKeyValuePair();
        const sum = if (sums.fetchSwapRemove(@intCast(kv_pair.hash))) |entry| entry.value else 0;
        try std.testing.expectEqual(sum, try kv_pair.value_cursor.readUint());
    }
    try std.testing.expectEqual(0, sums.count());
}

/// replacement for the removed `"str" ** n` syntax
fn repeat(comptime s: []const u8, comptime n: usize) *const [s.len * n]u8 {
    return comptime blk: {
        const chunks: [n][s.len]u8 = @splat(s[0..s.len].*);
        break :blk @ptrCast(&chunks);
    };
}
