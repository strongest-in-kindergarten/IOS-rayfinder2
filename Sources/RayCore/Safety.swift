import Foundation
#if canImport(Darwin)
import Darwin
#else
import Glibc
#endif

public struct IPAddress {
    public let bytes: [UInt8]
    public init?(_ string: String) {
        var v4 = in_addr(), v6 = in6_addr()
        if string.withCString({ inet_pton(AF_INET, $0, &v4) }) == 1 { bytes = withUnsafeBytes(of: v4) { Array($0) }; return }
        if string.withCString({ inet_pton(AF_INET6, $0, &v6) }) == 1 { bytes = withUnsafeBytes(of: v6) { Array($0) }; return }
        return nil
    }
    private init(bytes: [UInt8]) { self.bytes = bytes }
    public var mappedIPv4: IPAddress? {
        guard bytes.count == 16, bytes[0...9].allSatisfy({ $0 == 0 }), bytes[10] == 255, bytes[11] == 255 else { return nil }
        return IPAddress(bytes: Array(bytes[12...15]))
    }
    public var isPrivate: Bool {
        if bytes.count == 16 {
            if let mapped = mappedIPv4 { return mapped.isPrivate }
            return bytes.allSatisfy { $0 == 0 } || (bytes[0...14].allSatisfy { $0 == 0 } && bytes[15] == 1) || (bytes[0] & 0xfe == 0xfc) || (bytes[0] == 0xfe && bytes[1] & 0xc0 == 0x80) || bytes[0] == 0xff
        }
        let a = bytes[0], b = bytes[1], c = bytes[2]
        return a == 0 || a == 10 || a == 127 || a >= 224 || (a == 169 && b == 254) || (a == 172 && (16...31).contains(b)) || (a == 192 && b == 168) || (a == 192 && b == 0 && c == 0) || (a == 100 && (64...127).contains(b)) || (a == 198 && (b == 18 || b == 19))
    }
}
public struct CIDR {
    public let bytes: [UInt8]
    public let prefix: Int
    public init?(_ line: String) {
        let noComment = String(line.prefix { $0 != "#" }).trimmingCharacters(in: .whitespacesAndNewlines)
        let p = noComment.split(separator: "/", omittingEmptySubsequences: false)
        guard (1...2).contains(p.count), let ip = IPAddress(String(p[0])) else { return nil }
        let bits = p.count == 2 ? Int(p[1]) : ip.bytes.count * 8
        guard let bits, (0...ip.bytes.count * 8).contains(bits) else { return nil }
        bytes = ip.bytes; prefix = bits
    }
    public func contains(_ ip: IPAddress) -> Bool {
        guard ip.bytes.count == bytes.count else { return false }
        let whole = prefix / 8, rem = prefix % 8
        guard Array(ip.bytes.prefix(whole)) == Array(bytes.prefix(whole)) else { return false }
        if rem == 0 { return true }
        let mask = UInt8(0xff << (8 - rem) & 0xff)
        return ip.bytes[whole] & mask == bytes[whole] & mask
    }
}
public struct Blocklist {
    // Numeric merged IPv4 ranges permit O(log n) lookups on the 4,620+ FireHOL ranges.
    private let ranges: [(UInt32, UInt32)]
    private let ipv6: [CIDR]
    public init(_ text: String) {
        var entries: [(UInt32, UInt32)] = []; var v6: [CIDR] = []
        for line in text.components(separatedBy: .newlines) {
            guard let cidr = CIDR(line) else { continue }
            if cidr.bytes.count == 16 { v6.append(cidr); continue }
            let v = cidr.bytes.reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
            let mask: UInt32 = cidr.prefix == 0 ? 0 : UInt32.max << (32 - cidr.prefix)
            entries.append((v & mask, v | ~mask))
        }
        entries.sort { $0.0 < $1.0 }
        var merged: [(UInt32, UInt32)] = []
        for e in entries {
            if let last = merged.last, UInt64(e.0) <= UInt64(last.1) + 1 { merged[merged.count - 1].1 = max(last.1, e.1) }
            else { merged.append(e) }
        }
        ranges = merged; ipv6 = v6
    }
    public var count: Int { ranges.count + ipv6.count }
    public func contains(_ ip: IPAddress) -> Bool {
        if let v4 = ip.mappedIPv4 { return contains(v4) }
        if ip.bytes.count == 16 { return ipv6.contains { $0.contains(ip) } }
        let v = ip.bytes.reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
        var lo = 0, hi = ranges.count
        while lo < hi { let mid = (lo + hi) / 2; if ranges[mid].0 <= v { lo = mid + 1 } else { hi = mid } }
        return lo > 0 && v <= ranges[lo-1].1
    }
}
public enum Safety {
    public static func isPrivate(_ host: String) -> Bool {
        if let ip = IPAddress(host) { return ip.isPrivate }
        let h = host.lowercased(); return h == "localhost" || h.hasSuffix(".local") || h.hasSuffix(".internal") || h.hasSuffix(".localhost")
    }
    public static func traits(_ ob: [String: Any]) -> [String] {
        let stream = ob["streamSettings"] as? [String: Any] ?? [:]
        let settings = ob["settings"] as? [String: Any] ?? [:]
        let servers = (settings["vnext"] as? [[String:Any]]) ?? (settings["servers"] as? [[String:Any]]) ?? []
        let port = servers.first?["port"] as? Int ?? 0
        let bucket = [80, 443, 8443, 8080].contains(port) ? String(port) : "other"
        var out = ["\(ob["protocol"] as? String ?? "")/\(stream["network"] as? String ?? "tcp")/\(stream["security"] as? String ?? "none")/\(bucket)"]
        let tls = stream["tlsSettings"] as? [String:Any] ?? [:], reality = stream["realitySettings"] as? [String:Any] ?? [:]
        let ws = stream["wsSettings"] as? [String:Any] ?? [:], headers = ws["headers"] as? [String:String] ?? [:]
        let hu = stream["httpupgradeSettings"] as? [String:Any] ?? [:], x = stream["xhttpSettings"] as? [String:Any] ?? [:]
        for h in [tls["serverName"] as? String, reality["serverName"] as? String, headers["Host"], hu["host"] as? String, x["host"] as? String] {
            if let h, !h.isEmpty { out.append("host:" + h.lowercased()); break }
        }
        return out
    }
    public static func passes(_ c: Config, settings s: Settings, blocklist: Blocklist = Blocklist("")) -> Bool {
        let ob = c.outbound, stream = ob["streamSettings"] as? [String:Any] ?? [:], st = ob["settings"] as? [String:Any] ?? [:]
        let security = stream["security"] as? String ?? "none", proto = ob["protocol"] as? String ?? ""
        let tls = stream["tlsSettings"] as? [String:Any] ?? [:], reality = stream["realitySettings"] as? [String:Any] ?? [:]
        if !s.allowInsecure && (tls["allowInsecure"] as? Bool == true || reality["allowInsecure"] as? Bool == true) { return false }
        if !s.allowUnencrypted {
            let vn = (st["vnext"] as? [[String:Any]])?.first ?? [:]
            let user = (vn["users"] as? [[String:Any]])?.first ?? [:]
            let server = (st["servers"] as? [[String:Any]])?.first ?? [:]
            if proto == "vless", security == "none", (user["encryption"] as? String ?? "none") == "none" { return false }
            if proto == "vmess", ["none", "zero"].contains(user["security"] as? String ?? "") { return false }
            if proto == "shadowsocks", ["none", "plain"].contains(server["method"] as? String ?? "") { return false }
            if proto == "trojan", security == "none" { return false }
        }
        if s.blockPrivate && isPrivate(c.host) { return false }
        if s.useBlocklist, let ip = IPAddress(c.host), blocklist.contains(ip) { return false }
        return true
    }
}
