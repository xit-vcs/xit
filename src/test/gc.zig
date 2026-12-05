//! tests for garbage collection (xit mode only)

const std = @import("std");
const rp = @import("../repo.zig");
const obj = @import("../object.zig");
const hash = @import("../hash.zig");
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

test "gc" {
    const patch = @import("../patch.zig");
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

    // make random content, so the chunks are unique between tests
    // and cannot be compressed
    const content = try allocator.alloc(u8, 300_000);
    defer allocator.free(content);
    var prng = std.Random.DefaultPrng.init(43);
    prng.random().bytes(content);
    const keep_content = content[0..100_000];
    const side_content = content[100_000..250_000];
    const staged_content = content[250_000..];

    // commit a file on master, and another on a branch that is then deleted,
    // making its objects unreachable
    try addFile(.xit, repo_opts, &repo, io, allocator, "keep.bin", keep_content);
    const keep_commit = try repo.commit(io, allocator, .{ .message = "keep" });

    try repo.addBranch(io, .{ .name = "side" });
    {
        var result = try repo.switchDir(io, allocator, .{ .target = .{ .ref = .{ .kind = .head, .name = "side" } } });
        defer result.deinit();
    }
    try addFile(.xit, repo_opts, &repo, io, allocator, "side.bin", side_content);
    const side_commit = try repo.commit(io, allocator, .{ .message = "side" });
    try repo.patchAll(io, allocator, null);
    {
        var result = try repo.switchDir(io, allocator, .{ .target = .{ .ref = .{ .kind = .head, .name = "master" } } });
        defer result.deinit();
    }
    try repo.removeBranch(io, .{ .name = "side" });

    // stage a file without committing it. its blob is only reachable
    // through the index, so this verifies the index is a gc root.
    try addFile(.xit, repo_opts, &repo, io, allocator, "staged.bin", staged_content);

    // an otherwise unreachable object survives while supplied as an extra root
    _ = try repo.garbageCollect(io, allocator, .{ .extra_roots = &.{side_commit} }, null);
    try std.testing.expectEqual(2, (try repo.commitStats(io, allocator, .{ .oid = &side_commit })).?.first_parent_depth);
    {
        var moment = try repo.core.latestMoment();
        const state = rp.Repo(.xit, repo_opts).State(.read_only){ .core = &repo.core, .extra = .{ .moment = &moment } };
        var side_commit_object = try obj.Object(.xit, repo_opts).init(state, io, allocator, &side_commit);
        side_commit_object.deinit();
    }

    const result = try repo.garbageCollect(io, allocator, .{}, null);

    // the deleted branch's objects and chunks are gone, so the db shrank
    try std.testing.expect(result.size_after < result.size_before);

    // the deleted branch's commit can no longer be loaded
    {
        var moment = try repo.core.latestMoment();
        const state = rp.Repo(.xit, repo_opts).State(.read_only){ .core = &repo.core, .extra = .{ .moment = &moment } };
        if (obj.Object(.xit, repo_opts).init(state, io, allocator, &side_commit)) |object| {
            var side_commit_object = object;
            side_commit_object.deinit();
            return error.ObjectNotExpected;
        } else |err| switch (err) {
            error.ObjectNotFound => {},
            else => |e| return e,
        }
    }

    // its stats entry was pruned with it, while the live commit's
    // entry remains available.
    {
        var moment = try repo.core.latestMoment();
        try std.testing.expectEqual(null, try patch.readCommitStats(repo_opts, &moment, &side_commit));
    }
    try std.testing.expectEqual(1, (try repo.commitStats(io, allocator, .{ .oid = &keep_commit })).?.first_parent_depth);

    // committed content survived and reads back through the rewritten
    // chunk record positions
    {
        var work_dir = try temp.dir.openDir(io, "repo", .{});
        defer work_dir.close(io);

        try work_dir.deleteFile(io, "keep.bin");
        try repo.restore(io, allocator, "keep.bin");

        const actual = try work_dir.readFileAlloc(io, "keep.bin", allocator, .limited(keep_content.len * 2));
        defer allocator.free(actual);
        try std.testing.expectEqualSlices(u8, keep_content, actual);
    }

    // the write path still works on the adopted dbs: the staged blob
    // survived gc (via the index root) and can be committed and restored
    {
        _ = try repo.commit(io, allocator, .{ .message = "staged" });

        var work_dir = try temp.dir.openDir(io, "repo", .{});
        defer work_dir.close(io);

        try work_dir.deleteFile(io, "staged.bin");
        try repo.restore(io, allocator, "staged.bin");

        const actual = try work_dir.readFileAlloc(io, "staged.bin", allocator, .limited(staged_content.len * 2));
        defer allocator.free(actual);
        try std.testing.expectEqualSlices(u8, staged_content, actual);
    }

    // a second gc runs fine and everything still reads back
    {
        _ = try repo.garbageCollect(io, allocator, .{}, null);

        var work_dir = try temp.dir.openDir(io, "repo", .{});
        defer work_dir.close(io);

        try work_dir.deleteFile(io, "keep.bin");
        try repo.restore(io, allocator, "keep.bin");

        const actual = try work_dir.readFileAlloc(io, "keep.bin", allocator, .limited(keep_content.len * 2));
        defer allocator.free(actual);
        try std.testing.expectEqualSlices(u8, keep_content, actual);
    }
}

test "gc ignores stale temporary files" {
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

    {
        var repo = try rp.Repo(.xit, repo_opts).init(io, allocator, .{ .path = work_path });
        defer repo.deinit(io, allocator);
        try addFile(.xit, repo_opts, &repo, io, allocator, "hello.md", "hello, world!");
        _ = try repo.commit(io, allocator, .{ .message = "hello" });
    }

    var xit_dir = try temp.dir.openDir(io, "repo/.xit", .{});
    defer xit_dir.close(io);

    // a crash can leave db.gc behind. opening ignores it, and the next
    // collection replaces it.
    try xit_dir.writeFile(io, .{ .sub_path = "db.gc", .data = "junk" });

    var repo = try rp.Repo(.xit, repo_opts).open(io, allocator, .{ .path = work_path });
    defer repo.deinit(io, allocator);
    _ = try repo.garbageCollect(io, allocator, .{}, null);

    const actual = try repo.core.work_dir.readFileAlloc(io, "hello.md", allocator, .limited(1024));
    defer allocator.free(actual);
    try std.testing.expectEqualStrings("hello, world!", actual);
}

test "gc deletes segments only while no other repo is open" {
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

    // random content, so its chunks are its own
    const content = try allocator.alloc(u8, 400_000);
    defer allocator.free(content);
    var prng = std.Random.DefaultPrng.init(44);
    prng.random().bytes(content);
    const dead_content = content[0..200_000];
    const later_content = content[200_000..];

    // the only multi-chunk file is committed and then reset away, so
    // nothing in the first segment stays live
    try addFile(.xit, repo_opts, &repo, io, allocator, "small.txt", "small");
    const small_commit = try repo.commit(io, allocator, .{ .message = "small" });
    try addFile(.xit, repo_opts, &repo, io, allocator, "dead.bin", dead_content);
    _ = try repo.commit(io, allocator, .{ .message = "dead" });
    const dead_oid = blk: {
        var moment = try repo.core.latestMoment();
        const state = rp.Repo(.xit, repo_opts).State(.read_only){ .core = &repo.core, .extra = .{ .moment = &moment } };
        var index = try idx.Index(.xit, repo_opts).init(state, io, allocator);
        defer index.deinit();
        const entry = (index.entries.get("dead.bin") orelse return error.EntryNotFound)[0] orelse return error.EntryNotFound;
        break :blk std.fmt.bytesToHex(entry.oid, .lower);
    };
    var reset = try repo.resetDir(io, allocator, .{ .target = .{ .oid = &small_commit } });
    defer reset.deinit();

    // another open repo may still read through an older moment, so its
    // segments outlive a gc, which says how much they hold. the dead segment
    // was the highest-numbered, so an empty one after it keeps its number
    // from being reused.
    {
        var reader_repo = try rp.Repo(.xit, repo_opts).open(io, allocator, .{ .path = work_path });
        defer reader_repo.deinit(io, allocator);
        var moment = try reader_repo.core.latestMoment();

        const result = try repo.garbageCollect(io, allocator, .{}, null);
        try std.testing.expectEqual((try repo.core.repo_dir.statFile(io, "segments/0", .{})).size, result.size_waiting);

        const state = rp.Repo(.xit, repo_opts).State(.read_only){ .core = &reader_repo.core, .extra = .{ .moment = &moment } };
        var reader = try obj.ObjectReader(.xit, repo_opts).init(state, io, allocator, &dead_oid);
        defer reader.deinit();
        const actual = try reader.interface.allocRemaining(allocator, .unlimited);
        defer allocator.free(actual);
        try std.testing.expectEqualSlices(u8, dead_content, actual);
    }

    // once it is closed, the next gc deletes the segment it kept
    try std.testing.expectEqual(0, (try repo.garbageCollect(io, allocator, .{}, null)).size_waiting);

    // and a repo opened afterwards writes after the empty segment, not
    // into a segment numbered like the deleted one
    var later_repo = try rp.Repo(.xit, repo_opts).open(io, allocator, .{ .path = work_path });
    defer later_repo.deinit(io, allocator);
    try addFile(.xit, repo_opts, &later_repo, io, allocator, "later.bin", later_content);
    try std.testing.expectError(error.FileNotFound, repo.core.repo_dir.access(io, "segments/0", .{}));
    try std.testing.expect((try repo.core.repo_dir.statFile(io, "segments/1", .{})).size > 0);
}

test "gc with patches" {
    const patch = @import("../patch.zig");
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

    // A --- B [master]
    //  \
    //   `-- C [foo]
    //    \
    //     `-- D [trash] (deleted before gc)
    const middle = repeat("m\n", 128);
    try addFile(.xit, repo_opts, &repo, io, allocator, "f.txt", "a\nb\n" ++ middle ++ middle ++ "c\nd");
    _ = try repo.commit(io, allocator, .{ .message = "a" });
    try repo.addBranch(io, .{ .name = "foo" });
    try repo.addBranch(io, .{ .name = "trash" });

    // changing the line count replaces some gap chunks and shares the rest
    try addFile(.xit, repo_opts, &repo, io, allocator, "f.txt", "a\nb\n" ++ middle ++ middle ++ "e\nX\nd");
    const keep_oid = try repo.commit(io, allocator, .{ .message = "b" });

    {
        var result = try repo.switchDir(io, allocator, .{ .target = .{ .ref = .{ .kind = .head, .name = "foo" } } });
        defer result.deinit();
    }
    try addFile(.xit, repo_opts, &repo, io, allocator, "f.txt", "a\nf\n" ++ middle ++ middle ++ "c\nd");
    _ = try repo.commit(io, allocator, .{ .message = "c" });

    {
        var result = try repo.switchDir(io, allocator, .{ .target = .{ .ref = .{ .kind = .head, .name = "trash" } } });
        defer result.deinit();
    }
    try addFile(.xit, repo_opts, &repo, io, allocator, "trash.txt", "garbage");
    try addFile(.xit, repo_opts, &repo, io, allocator, "f.txt", "a\nb\n" ++ middle ++ middle ++ "c\ntrash");
    const trash_oid = try repo.commit(io, allocator, .{ .message = "d" });

    {
        var result = try repo.switchDir(io, allocator, .{ .target = .{ .ref = .{ .kind = .head, .name = "master" } } });
        defer result.deinit();
    }
    try repo.patchAll(io, allocator, null);
    try repo.removeBranch(io, .{ .name = "trash" });

    // keep the discarded branch through an extra root, then collect it.
    // its insertion and replacement records should both be removed.
    for ([_][]const [hash.hexLen(repo_opts.hash)]u8{ &.{trash_oid}, &.{} }, [_]usize{ 5, 3 }) |roots, expected| {
        const result = try repo.garbageCollect(io, allocator, .{ .extra_roots = roots }, null);
        try std.testing.expect(result.size_after < result.size_before);
        const moment = try repo.core.latestMoment();
        for ([_][]const u8{ "patch-id->edit-list", "edit-id->edit" }) |name| {
            const map = try rp.Repo(.xit, repo_opts).DB.CountedHashMap(.read_only).init((try moment.getCursor(hash.hashInt(repo_opts.hash, name))).?);
            var iter = try map.iterator();
            var count: usize = 0;
            while (try iter.next()) |_| count += 1;
            try std.testing.expectEqual(expected, count);
            // pruning keeps the stored count in step with the entries
            try std.testing.expectEqual(expected, try map.count());
        }
        const summaries = try rp.Repo(.xit, repo_opts).DB.CountedHashMap(.read_only).init((try moment.getCursor(hash.hashInt(repo_opts.hash, patch.COMMIT_ID_TO_STATS_KEY))).?);
        try std.testing.expectEqual(roots.len > 0, try summaries.getCursor(try hash.hexToInt(repo_opts.hash, &trash_oid)) != null);
        try std.testing.expectEqualDeep(patch.CommitStats{ .first_parent_depth = 2, .lines_added = 1, .lines_changed = 1, .bytes_added = 2, .files_changed = 1, .tree_bytes = 521, .tree_files = 1 }, (try repo.commitStats(io, allocator, .{ .oid = &keep_oid })).?);
    }

    // create an insertion from the surviving gaps, then merge after gc
    try addFile(.xit, repo_opts, &repo, io, allocator, "f.txt", "a\nb\n" ++ middle ++ "Y\n" ++ middle ++ "e\nX\nd");
    _ = try repo.commit(io, allocator, .{ .message = "insert" });
    try repo.patchAll(io, allocator, null);
    {
        var merge = try repo.merge(io, allocator, .{ .kind = .full, .action = .{ .new = .{ .source = &.{.{ .ref = .{ .kind = .head, .name = "foo" } }} } } }, null);
        defer merge.deinit();
        try std.testing.expect(.success == merge.result);

        const f_txt_content = try repo.core.work_dir.readFileAlloc(io, "f.txt", allocator, .limited(1024));
        defer allocator.free(f_txt_content);
        try std.testing.expectEqualStrings("a\nf\n" ++ middle ++ "Y\n" ++ middle ++ "e\nX\nd", f_txt_content);
    }
}

/// replacement for the removed `"str" ** n` syntax
fn repeat(comptime s: []const u8, comptime n: usize) *const [s.len * n]u8 {
    return comptime blk: {
        const chunks: [n][s.len]u8 = @splat(s[0..s.len].*);
        break :blk @ptrCast(&chunks);
    };
}
