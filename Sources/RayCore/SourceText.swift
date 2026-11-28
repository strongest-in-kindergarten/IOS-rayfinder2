import Foundation

// Text-only extraction; there is no network fetching in this stage of the port.
public enum SourceText {
    public static func extract(_ text: String) -> [String] {
        let sep = try! NSRegularExpression(pattern: #"[,;|](?=(?i:vmess|vless|trojan|ss)://)"#)
        let link = try! NSRegularExpression(pattern: #"(?i)(?<![A-Za-z0-9+.\-])(?:vmess|vless|trojan|ss)://[^\s\"'<>]+"#)
        func collect(_ input: String) -> [String] {
            let full = NSRange(input.startIndex..<input.endIndex, in: input)
            let separated = sep.stringByReplacingMatches(in: input, range: full, withTemplate: "\n")
            let ns = separated as NSString
            return link.matches(in: separated, range: NSRange(location: 0, length: ns.length)).compactMap { m in
                var s = ns.substring(with: m.range)
                while let c = s.last, ")]}>.\"'".contains(c) { s.removeLast() }
                guard s.utf16.count > 8 && s.utf16.count <= 3000 else { return nil }
                for (a,b) in [("&amp;", "&"), ("&quot;", "\""), ("&#39;", "'"), ("&lt;", "<"), ("&gt;", ">"), ("&#38;", "&")] { s = s.replacingOccurrences(of: a, with: b) }
                return s
            }
        }
        var current = text
        var result = collect(current)
        for _ in 0..<3 where result.isEmpty {
            guard let data = Parser.decode64(current), let decoded = String(data: data, encoding: .utf8), !decoded.isEmpty, decoded != current else { break }
            let count = decoded.utf16.count
            let printable = decoded.utf16.filter { $0 == 10 || $0 == 13 || $0 == 9 || ($0 >= 32 && $0 < 127) }.count
            guard printable >= count * 9 / 10 else { break }
            current = decoded; result = collect(current)
        }
        return result
    }
    public static func mirrors(_ source: String) -> [String] {
        guard let url = URLComponents(string: source), url.scheme == "https", url.host == "raw.githubusercontent.com" else { return [source] }
        let p = url.path.split(separator: "/").map(String.init)
        guard p.count >= 4 else { return [source] }
        let refs = p.count >= 6 && p[2] == "refs" && p[3] == "heads"
        let branch = refs ? p[4] : p[2], tail = p.dropFirst(refs ? 5 : 3).joined(separator: "/")
        guard !tail.isEmpty else { return [source] }
        return [source] + ["cdn.jsdelivr.net", "fastly.jsdelivr.net", "gcore.jsdelivr.net"].map { "https://\($0)/gh/\(p[0])/\(p[1])@\(branch)/\(tail)" }
    }
}
