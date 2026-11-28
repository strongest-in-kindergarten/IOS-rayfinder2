import Foundation

public enum Ordering {
    public static func rank(id: String, seen: Set<String>, statuses: [String:String], failed: [String:Int64], now: Int64) -> Int {
        if !seen.contains(id) { return 0 }
        if statuses[id] == "works" { return 1 }
        if statuses[id] == "dead" { return 3 }
        if let last = failed[id], now - last < 6 * 60 * 60 * 1000 { return 4 }
        return 2
    }
    public static func interleave(_ configs: [Config], sourceOrder: [String]) -> [Config] {
        var buckets: [String:[Config]] = [:]; var encountered: [String] = []
        for c in configs { if buckets[c.source] == nil { encountered.append(c.source) }; buckets[c.source, default: []].append(c) }
        var order: [String] = []; for s in sourceOrder where buckets[s] != nil && !order.contains(s) { order.append(s) }
        for s in encountered where !order.contains(s) { order.append(s) }
        var cursor: [String:Int] = [:]; var result: [Config] = []; var more = true
        while more {
            more = false
            for (i, source) in order.enumerated() {
                let bucket = buckets[source] ?? [], weight = Defaults.weight(index: sourceOrder.firstIndex(of: source) ?? i, url: source)
                var pos = cursor[source] ?? 0
                for _ in 0..<weight where pos < bucket.count { result.append(bucket[pos]); pos += 1; more = true }
                cursor[source] = pos
            }
        }
        return result
    }
    public static func capDominantSource(_ configs: [Config], limit: Int) -> [Config] {
        guard limit > 0 else { return [] }
        if configs.count <= limit { return configs }
        if Set(configs.map(\.source)).count < 3 { return Array(configs.prefix(limit)) }
        let cap = max(limit / 2, 1); var counts: [String:Int] = [:]; var out: [Config] = []
        for c in configs { if out.count >= limit { break }; if counts[c.source, default: 0] < cap { counts[c.source, default: 0] += 1; out.append(c) } }
        return out
    }
}
