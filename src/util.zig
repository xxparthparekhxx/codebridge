//! Time, random tokens and hashing.
const std = @import("std");
const Io = std.Io;

pub fn now(io: Io) i64 {
    return Io.Timestamp.now(io, .real).toSeconds();
}

pub fn nowMs(io: Io) i64 {
    return Io.Timestamp.now(io, .awake).toMilliseconds();
}

/// 256 bits from the operating system, as URL-safe text.
pub const Token = [43]u8;
pub fn randomToken(io: Io) !Token {
    var raw: [32]u8 = undefined;
    try io.randomSecure(&raw);
    var out: Token = undefined;
    _ = std.base64.url_safe_no_pad.Encoder.encode(&out, &raw);
    return out;
}

/// Short code a person types, without characters that look alike. About 40 bits.
pub const UserCode = [9]u8;
pub fn randomUserCode(io: Io) !UserCode {
    const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"; // 32 characters, so masking is unbiased
    var raw: [8]u8 = undefined;
    try io.randomSecure(&raw);
    var out: UserCode = undefined;
    for (0..8) |i| out[if (i < 4) i else i + 1] = alphabet[raw[i] & 31];
    out[4] = '-';
    return out;
}

pub const Hash = [64]u8;
pub fn sha256(data: []const u8) Hash {
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(data, &digest, .{});
    return std.fmt.bytesToHex(digest, .lower);
}

/// PKCE S256: does this verifier match the challenge sent earlier?
pub fn pkceMatches(verifier: []const u8, challenge: []const u8) bool {
    if (verifier.len < 43 or verifier.len > 128) return false;
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(verifier, &digest, .{});
    var expected: [43]u8 = undefined;
    _ = std.base64.url_safe_no_pad.Encoder.encode(&expected, &digest);
    return std.mem.eql(u8, &expected, challenge);
}

test "pkce example from RFC 7636" {
    try std.testing.expect(pkceMatches("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk", "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"));
    try std.testing.expect(!pkceMatches("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXX", "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"));
    try std.testing.expect(!pkceMatches("short", "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"));
}

test "tokens and codes" {
    const a = try randomToken(std.testing.io);
    const b = try randomToken(std.testing.io);
    try std.testing.expect(!std.mem.eql(u8, &a, &b));
    const code = try randomUserCode(std.testing.io);
    try std.testing.expect(code[4] == '-');
}
