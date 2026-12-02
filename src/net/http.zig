const std = @import("std");
const net_wire = @import("./wire.zig");

pub const HttpState = struct {
    http_client: std.http.Client,
    read_request: ?std.http.Client.Request,
    write_request: ?std.http.Client.Request,
    body_writer: ?std.http.BodyWriter,
    // where the open request's response body is read from. std hands back
    // either a reader inside the request or the connection's own, so later
    // reads use the one it gave.
    response_body: ?*std.Io.Reader,
    arena: *std.heap.ArenaAllocator,
    allocator: std.mem.Allocator,

    pub fn init(io: std.Io, allocator: std.mem.Allocator) !HttpState {
        var arena = try allocator.create(std.heap.ArenaAllocator);
        arena.* = .init(allocator);
        errdefer {
            arena.deinit();
            allocator.destroy(arena);
        }

        const client: std.http.Client = .{ .io = io, .allocator = arena.allocator() };
        // TODO: call `initDefaultProxies` here. the call was removed
        // because it requires an env map, which needs to be passed here
        // all the way from the main fn.

        return .{
            .http_client = client,
            .read_request = null,
            .write_request = null,
            .body_writer = null,
            .response_body = null,
            .arena = arena,
            .allocator = allocator,
        };
    }

    pub fn deinit(self: *HttpState) void {
        self.http_client.deinit();
        close(self);
        self.arena.deinit();
        self.allocator.destroy(self.arena);
        self.* = undefined;
    }

    pub fn close(self: *HttpState) void {
        if (self.read_request) |*req| {
            req.deinit();
            self.read_request = null;
        }
        if (self.write_request) |*req| {
            req.deinit();
            self.write_request = null;
        }
        self.body_writer = null;
        self.response_body = null;
    }
};

pub const HttpStream = struct {
    wire_state: *HttpState,
    service: *const HttpInfo,
    url: []const u8,

    pub fn init(
        wire_state: *HttpState,
        url: []const u8,
        wire_action: net_wire.WireAction,
    ) !HttpStream {
        const service = switch (wire_action) {
            .list_upload_pack => &upload_pack_ls_info,
            .list_receive_pack => &receive_pack_ls_info,
            .upload_pack => &upload_pack_info,
            .receive_pack => &receive_pack_info,
        };

        return .{
            .service = service,
            .wire_state = wire_state,
            .url = url,
        };
    }

    pub fn deinit(_: *HttpStream) void {}

    pub fn write(
        self: *HttpStream,
        allocator: std.mem.Allocator,
        buffer: [*]const u8,
        len: usize,
    ) !void {
        if (self.wire_state.body_writer) |*body_writer| {
            try body_writer.writer.writeAll(buffer[0..len]);
            try body_writer.flush();
        } else {
            var request = try HttpRequest.init(allocator, self);
            defer request.deinit(allocator);
            try self.initWriteRequest(&request, buffer[0..len]);
        }
    }

    pub fn read(
        self: *HttpStream,
        allocator: std.mem.Allocator,
        buffer: [*]u8,
        len: usize,
    ) !usize {
        switch (self.service.method) {
            .GET => return if (self.wire_state.read_request) |*req|
                try readAny(self.wire_state.response_body orelse unreachable, buffer[0..len]) orelse {
                    req.deinit();
                    self.wire_state.read_request = null;
                    self.wire_state.response_body = null;
                    return 0;
                }
            else
                try self.initReadRequest(allocator, buffer[0..len]),
            .POST => return if (self.wire_state.write_request) |*req|
                try self.readPost(req, buffer[0..len]) orelse {
                    req.deinit();
                    self.wire_state.write_request = null;
                    self.wire_state.body_writer = null;
                    self.wire_state.response_body = null;
                    return 0;
                }
            else
                0,
            else => return error.UnexpectedHttpMethod,
        }
    }

    fn readAny(reader: *std.Io.Reader, buffer: []u8) !?usize {
        const size = try reader.readSliceShort(buffer);
        if (size == 0) return null;
        return size;
    }

    fn initReadRequest(
        self: *HttpStream,
        allocator: std.mem.Allocator,
        buffer: []u8,
    ) !usize {
        var request = try HttpRequest.init(allocator, self);
        defer request.deinit(allocator);

        const uri = try std.Uri.parse(request.url);

        // the body reader can point into the request, so the request is made
        // where it stays. a redirect is left to `handleResponse`, since std
        // would follow it with the url, which is freed by then.
        self.wire_state.read_request = try self.wire_state.http_client.request(request.method, uri, .{
            .keep_alive = false,
            .redirect_behavior = .unhandled,
        });
        const req = &(self.wire_state.read_request orelse unreachable);
        errdefer {
            req.deinit();
            self.wire_state.read_request = null;
            self.wire_state.response_body = null;
        }

        try req.sendBodiless();

        var response = try req.receiveHead(&.{});
        try self.handleResponse(response.head, true);
        const body = response.reader(&.{});
        self.wire_state.response_body = body;

        return try readAny(body, buffer) orelse error.UnexpectedEndOfStream;
    }

    fn initWriteRequest(
        self: *HttpStream,
        request: *const HttpRequest,
        buffer: []const u8,
    ) !void {
        const uri = try std.Uri.parse(request.url);

        // the body writer keeps a pointer to the request, so the request is
        // made where it stays. a redirect is left to `handleResponse`, since
        // std would follow it with the url and headers, which are gone by then.
        self.wire_state.write_request = try self.wire_state.http_client.request(request.method, uri, .{
            .keep_alive = false,
            .redirect_behavior = .unhandled,
        });
        const req = &(self.wire_state.write_request orelse unreachable);
        errdefer {
            req.deinit();
            self.wire_state.write_request = null;
        }

        req.transfer_encoding = if (request.chunked)
            .chunked
        else
            .{ .content_length = buffer.len };
        if (request.content_type) |content_type| {
            req.headers.content_type = .{ .override = content_type };
        }
        req.handle_continue = false;
        req.extra_headers = &.{
            .{ .name = "accept", .value = request.accept },
        };

        var body_writer = try req.sendBody(&.{});
        try body_writer.writer.writeAll(buffer);
        try body_writer.flush();

        self.wire_state.body_writer = body_writer;
    }

    fn readPost(
        self: *HttpStream,
        req: *std.http.Client.Request,
        buffer: []u8,
    ) !?usize {
        const body = self.wire_state.response_body orelse body: {
            var body_writer = self.wire_state.body_writer orelse return error.BodyWriterNotFound;
            try body_writer.end();

            var response = try req.receiveHead(&.{});
            try self.handleResponse(response.head, false);
            const reader = response.reader(&.{});
            self.wire_state.response_body = reader;
            break :body reader;
        };

        return try readAny(body, buffer);
    }

    fn handleResponse(
        self: *HttpStream,
        head: std.http.Client.Response.Head,
        allow_replay: bool,
    ) !void {
        switch (head.status) {
            .moved_permanently, .found, .see_other, .temporary_redirect, .permanent_redirect => {
                if (!allow_replay) return error.HttpRedirectUnexpected;
                if (head.location != null) return error.HttpRedirectNotImplemented;
                return error.HttpRedirectWithoutLocation;
            },
            .unauthorized, .proxy_auth_required => return error.HttpUnauthorized,
            .ok => {},
            else => return error.HttpStatusCodeUnexpected,
        }

        if (head.content_type) |content_type| {
            if (!std.mem.eql(u8, content_type, self.service.response_type)) {
                return error.HttpContentTypeInvalid;
            }
        } else {
            return error.HttpContentTypeMissing;
        }
    }
};

const HttpInfo = struct {
    method: std.http.Method,
    url: []const u8,
    request_type: ?[]const u8,
    response_type: []const u8,
    chunked: bool,
};

const upload_pack_ls_info = HttpInfo{
    .method = .GET,
    .url = "/info/refs?service=git-upload-pack",
    .request_type = null,
    .response_type = "application/x-git-upload-pack-advertisement",
    .chunked = false,
};

const upload_pack_info = HttpInfo{
    .method = .POST,
    .url = "/git-upload-pack",
    .request_type = "application/x-git-upload-pack-request",
    .response_type = "application/x-git-upload-pack-result",
    .chunked = false,
};

const receive_pack_ls_info = HttpInfo{
    .method = .GET,
    .url = "/info/refs?service=git-receive-pack",
    .request_type = null,
    .response_type = "application/x-git-receive-pack-advertisement",
    .chunked = false,
};

const receive_pack_info = HttpInfo{
    .method = .POST,
    .url = "/git-receive-pack",
    .request_type = "application/x-git-receive-pack-request",
    .response_type = "application/x-git-receive-pack-result",
    .chunked = true,
};

const HttpRequest = struct {
    method: std.http.Method,
    url: []const u8,
    accept: []const u8,
    content_type: ?[]const u8,
    chunked: bool,

    fn init(
        allocator: std.mem.Allocator,
        stream: *HttpStream,
    ) !HttpRequest {
        var uri = try std.Uri.parse(stream.url);
        const base_path = switch (uri.path) {
            .raw => |s| s,
            .percent_encoded => |s| s,
        };

        const path = try allocator.print("{s}{s}", .{ base_path, stream.service.url });
        defer allocator.free(path);

        var uri_writer = std.Io.Writer.Allocating.init(allocator);
        defer uri_writer.deinit();

        uri.path = .{ .percent_encoded = path };
        try uri.writeToStream(&uri_writer.writer, .{ .scheme = true, .authority = true, .path = true, .port = true });

        const url = try allocator.dupe(u8, uri_writer.written());
        errdefer allocator.free(url);

        return .{
            .method = stream.service.method,
            .url = url,
            .accept = stream.service.response_type,
            .content_type = stream.service.request_type,
            .chunked = stream.service.chunked,
        };
    }

    fn deinit(self: *HttpRequest, allocator: std.mem.Allocator) void {
        allocator.free(self.url);
    }
};
