import Foundation
import CoreFoundation

public enum Canonical {
    private static func quote(_ s: String) -> String {
        var r = "\""
        for c in s.unicodeScalars {
            switch c.value {
            case 34: r += "\\\""
            case 92: r += "\\\\"
            case 10: r += "\\n"
            case 13: r += "\\r"
            case 9: r += "\\t"
            case 0..<32: r += String(format: "\\u%04x", c.value)
            default: r.unicodeScalars.append(c)
            }
        }
        return r + "\""
    }
    public static func stringify(_ value: Any) -> String {
        if value is NSNull { return "null" }
        if let d = value as? [String: Any] { return "{" + d.keys.sorted().map { quote($0) + ":" + stringify(d[$0]!) }.joined(separator: ",") + "}" }
        if let a = value as? [Any] { return "[" + a.map(stringify).joined(separator: ",") + "]" }
        if let s = value as? String { return quote(s) }
        if let n = value as? NSNumber {
            if CFGetTypeID(n) == CFBooleanGetTypeID() { return n.boolValue ? "true" : "false" }
            return n.stringValue
        }
        return quote(String(describing: value))
    }
    public static func endpointKey(_ outbound: [String: Any]) -> String {
        var h: UInt32 = 0x811c9dc5
        for byte in stringify(outbound).utf8 { h = (h ^ UInt32(byte)) &* 0x01000193 }
        return String(format: "%08x", h)
    }
    public static func jsonDepthValid(_ data: Data, maxDepth: Int = 128) -> Bool {
        var depth = 0, quoted = false, escaped = false
        for byte in data {
            if quoted { if escaped { escaped = false } else if byte == 92 { escaped = true } else if byte == 34 { quoted = false } }
            else if byte == 34 { quoted = true }
            else if byte == 91 || byte == 123 { depth += 1; if depth > maxDepth { return false } }
            else if byte == 93 || byte == 125 { depth -= 1; if depth < 0 { return false } }
        }
        return depth == 0 && !quoted
    }
}
