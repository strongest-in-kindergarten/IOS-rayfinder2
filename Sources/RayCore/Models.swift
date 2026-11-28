import Foundation

public struct Site: Codable, Equatable {
    public var key: String
    public var url: String
    public var match: String
    public var label: String
    public init(key: String, url: String, match: String, label: String) { self.key = key; self.url = url; self.match = match; self.label = label }
    private enum CodingKeys: String, CodingKey { case key, url, match, label }
    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        url = try c.decodeIfPresent(String.self, forKey: .url) ?? ""
        match = try c.decodeIfPresent(String.self, forKey: .match) ?? ""
        let savedLabel = try c.decodeIfPresent(String.self, forKey: .label) ?? ""
        label = savedLabel.isEmpty ? url : savedLabel
        let savedKey = try c.decodeIfPresent(String.self, forKey: .key) ?? ""
        key = savedKey.isEmpty ? Self.key(for: label) : savedKey
    }
    private static func key(for label: String) -> String {
        var result = ""
        for c in label.lowercased().unicodeScalars {
            if (97...122).contains(c.value) || (48...57).contains(c.value) { result.unicodeScalars.append(c) }
            else if !result.isEmpty && !result.hasSuffix("_") { result += "_" }
        }
        while result.hasSuffix("_") { result.removeLast() }
        return result.isEmpty ? "site0" : result
    }
    public static func parse(_ text: String) -> [Site] {
        text.components(separatedBy: .newlines).compactMap { line in
            let p = line.components(separatedBy: "|").map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            guard p.count >= 3, !p[0].isEmpty, !p[2].isEmpty, p[1].hasPrefix("http://") || p[1].hasPrefix("https://"), URL(string: p[1])?.host != nil else { return nil }
            return Site(key: key(for: p[0]), url: p[1], match: p[2].lowercased(), label: p[0])
        }
    }
}

public struct Settings: Codable {
    public var sources = Defaults.sources
    public var extraLinks = ""
    public var blockPrivate = true
    public var useBlocklist = true
    public var allowUnencrypted = false
    public var allowInsecure = false
    public var maxResults = 30
    public var testCount = 2000
    public var minSpeedKbps = 200
    public var minSitesOk = 1
    public var requireStability = false
    public var sites = Defaults.sites
    public var cachedBlocklistAt: Int64 = 0
    public init() {}
    private enum CodingKeys: String, CodingKey { case sources, extraLinks, blockPrivate, useBlocklist, allowUnencrypted, allowInsecure, maxResults, testCount, minSpeedKbps, minSitesOk, requireStability, sites, cachedBlocklistAt }
    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let savedSources = try c.decodeIfPresent([String].self, forKey: .sources)
        if let savedSources, !savedSources.isEmpty, !savedSources.contains(where: { $0.contains("barry-far/V2ray-Config") }) { sources = Defaults.repairedSources(savedSources) }
        extraLinks = try c.decodeIfPresent(String.self, forKey: .extraLinks) ?? ""
        blockPrivate = try c.decodeIfPresent(Bool.self, forKey: .blockPrivate) ?? true
        useBlocklist = try c.decodeIfPresent(Bool.self, forKey: .useBlocklist) ?? true
        allowUnencrypted = try c.decodeIfPresent(Bool.self, forKey: .allowUnencrypted) ?? false
        allowInsecure = try c.decodeIfPresent(Bool.self, forKey: .allowInsecure) ?? false
        maxResults = max(10, min(500, try c.decodeIfPresent(Int.self, forKey: .maxResults) ?? 30))
        testCount = max(50, min(20000, try c.decodeIfPresent(Int.self, forKey: .testCount) ?? 2000))
        var speed = try c.decodeIfPresent(Int.self, forKey: .minSpeedKbps) ?? 200
        var siteCount = try c.decodeIfPresent(Int.self, forKey: .minSitesOk) ?? 1
        // v2.0 wrote this exact pair, even though it was overly strict.
        if speed == 500 && siteCount == 2 { speed = 300; siteCount = 1 }
        minSpeedKbps = max(50, min(5000, speed))
        if let saved = try c.decodeIfPresent([Site].self, forKey: .sites), !saved.isEmpty { sites = saved.filter { ($0.url.hasPrefix("http://") || $0.url.hasPrefix("https://")) && !$0.match.isEmpty }; if sites.isEmpty { sites = Defaults.sites } }
        minSitesOk = max(1, min(sites.count, siteCount))
        requireStability = try c.decodeIfPresent(Bool.self, forKey: .requireStability) ?? false
        cachedBlocklistAt = try c.decodeIfPresent(Int64.self, forKey: .cachedBlocklistAt) ?? 0
    }
}

// Outbound is kept as an object to match Xray's JSON and Android's model.
public struct Config {
    public let link: String
    public var source: String
    public let proto: String
    public let host: String
    public let port: Int
    public let outbound: [String: Any]
    public var pingMs = 0
    public var speedKbps: Double = 0
    public var sitesOk: [String] = []
    public var status = "untested"
    public var addedAt: Int64 = Int64(Date().timeIntervalSince1970 * 1000)
    // Per-run results are distinct from the user's own persistent status mark.
    public var passed = false
    public var updated = false
    public var id: String { Canonical.endpointKey(outbound) }
    public var traits: [String] { Safety.traits(outbound) }
    public init(link: String, source: String = "", proto: String, host: String, port: Int, outbound: [String: Any]) {
        self.link = link; self.source = source; self.proto = proto; self.host = host; self.port = port; self.outbound = outbound
    }
}
