import XCTest
@testable import RayCore

final class CoreTests: XCTestCase {
    func fixture(_ name: String) throws -> Data {
        try Data(contentsOf: XCTUnwrap(Bundle.module.url(forResource: name, withExtension: nil, subdirectory: "Fixtures")))
    }
    func testDocumentedDefaultsAndMigration() throws {
        let d = Settings()
        XCTAssertEqual(d.sources.count, 15); XCTAssertEqual(d.testCount, 2000); XCTAssertEqual(d.minSpeedKbps, 200)
        XCTAssertEqual(d.minSitesOk, 1); XCTAssertEqual(d.maxResults, 30); XCTAssertFalse(d.requireStability)
        XCTAssertEqual(d.sites.map(\.key), ["youtube", "instagram", "twitch", "aistudio", "github"])
        let old = try JSONDecoder().decode(Settings.self, from: Data("{}".utf8))
        XCTAssertEqual(old.minSpeedKbps, 200); XCTAssertEqual(old.minSitesOk, 1)
        let migrate = try JSONDecoder().decode(Settings.self, from: Data(#"{"minSpeedKbps":500,"minSitesOk":2}"#.utf8))
        XCTAssertEqual(migrate.minSpeedKbps, 300); XCTAssertEqual(migrate.minSitesOk, 1)
        let chosen = try JSONDecoder().decode(Settings.self, from: Data(#"{"minSpeedKbps":500,"minSitesOk":1,"testCount":10000}"#.utf8))
        XCTAssertEqual(chosen.minSpeedKbps, 500); XCTAssertEqual(chosen.testCount, 10000)
        let huge = try JSONDecoder().decode(Settings.self, from: Data(#"{"testCount":999999,"maxResults":1}"#.utf8))
        XCTAssertEqual(huge.testCount, 20000); XCTAssertEqual(huge.maxResults, 10)
        let restored = try JSONDecoder().decode(Settings.self, from: JSONEncoder().encode(chosen))
        XCTAssertEqual(restored.minSpeedKbps, 500)
        let savedSite = try JSONDecoder().decode(Settings.self, from: Data(#"{"sites":[{"url":"https://example.com/","match":"hello","label":"Example Site"}]}"#.utf8))
        XCTAssertEqual(savedSite.sites.first?.key, "example_site")
    }
    func testSourceRepairWeightsAndMirrors() {
        let input = Array(Defaults.sources.prefix(6)) + ["https://example.com/mine"]
        let repaired = Defaults.repairedSources(input)
        XCTAssertEqual(repaired.count, 16); XCTAssertTrue(repaired.contains("https://example.com/mine"))
        XCTAssertEqual(Defaults.weight(index: 0, url: "https://example.com/a"), 3)
        XCTAssertEqual(Defaults.weight(index: 3, url: "https://example.com/a"), 2)
        XCTAssertEqual(Defaults.weight(index: 8, url: "https://example.com/a"), 1)
        XCTAssertEqual(Defaults.weight(index: 0, url: Defaults.sources[7]), 1)
        XCTAssertEqual(Defaults.weight(index: 6, url: Defaults.sources[6]), 2)
        let list = SourceText.mirrors(Defaults.sources[5]); XCTAssertEqual(list.count, 4)
        XCTAssertTrue(list[1].contains("@main/output_iran/"))
    }
    func testSourceExtractionAndBase64Regressions() {
        let text = "vmess://abc\nvless://id@example.com:443?security=tls#n"
        XCTAssertEqual(SourceText.extract(text).count, 2)
        let a = Data(text.utf8).base64EncodedString(), b = Data(a.utf8).base64EncodedString()
        XCTAssertEqual(SourceText.extract(a).count, 2); XCTAssertEqual(SourceText.extract(b).count, 2)
        XCTAssertTrue(SourceText.extract(" \n \t ").isEmpty)
        XCTAssertTrue(SourceText.extract("xxvless://id@example.com:443").isEmpty)
        XCTAssertEqual(SourceText.extract("vless://x@x:443,trojan://y@y:443").count, 2)
        XCTAssertTrue(SourceText.extract("vless://x@example.com:443?a=1&amp;b=2").first!.contains("&b=2"))
        XCTAssertNil(Parser.decode64(String(repeating: "A", count: 4*1024*1024+1)))
    }
    func testParserTransportsAndCredentials() throws {
        let ws = try XCTUnwrap(Parser.parse("vless://id@example.com:443?security=tls&type=ws&path=%2Fchat&host=cdn.example.com&sni=sni.example.com#my%20phone"))
        let stream = try XCTUnwrap(ws.outbound["streamSettings"] as? [String:Any]), w = try XCTUnwrap(stream["wsSettings"] as? [String:Any])
        XCTAssertEqual(w["path"] as? String, "/chat"); XCTAssertEqual((w["headers"] as? [String:String])?["Host"], "cdn.example.com")
        XCTAssertEqual((stream["tlsSettings"] as? [String:Any])?["serverName"] as? String, "sni.example.com")
        XCTAssertTrue(ws.traits.contains("host:sni.example.com"))
        let reality = try XCTUnwrap(Parser.parse("vless://id@example.com:443?security=reality&pbk=abc123&sid=def&sni=www.microsoft.com&type=tcp"))
        XCTAssertEqual(((reality.outbound["streamSettings"] as? [String:Any])?["realitySettings"] as? [String:Any])?["publicKey"] as? String, "abc123")
        let grpc = try XCTUnwrap(Parser.parse("trojan://pass@example.com:443?security=tls&type=grpc&serviceName=myservice"))
        XCTAssertEqual(((grpc.outbound["streamSettings"] as? [String:Any])?["grpcSettings"] as? [String:Any])?["serviceName"] as? String, "myservice")
        XCTAssertEqual(Parser.parse("ss://id@example.com:443?security=tls&pbk=abc&type=tcp")?.proto, "vless")
        XCTAssertEqual(Parser.parse("ss://aes-256-gcm:pass@example.net:8388#n")?.host, "example.net")
        XCTAssertNil(Parser.parse("vless://id@example.com:0?security=tls"))
        XCTAssertNil(Parser.parse("vless://id@example.com:99999?security=tls"))
        XCTAssertNil(Parser.parse("vless://id@example.com:?security=tls"))
        XCTAssertNil(Parser.parse("vless://id@example.com:443?security=tls&type=tcp&headerType=http"))
        XCTAssertNil(Parser.parse("vless://id@example.com:443?security=tls&allowInsecure=1"))
        let json = #"{"v":"2","add":"example.org","port":"443","id":"b831381d-6324-4d53-ad4f-8cda48b30811","aid":"0","net":"ws","type":"none","host":"cdn.example.org","path":"/ws","tls":"tls","sni":"example.org"}"#
        XCTAssertEqual(Parser.parse("vmess://" + Data(json.utf8).base64EncodedString())?.proto, "vmess")
    }
    func testSafetyAndCIDR() throws {
        XCTAssertTrue(Safety.isPrivate("127.0.0.1")); XCTAssertTrue(Safety.isPrivate("::ffff:127.0.0.1")); XCTAssertTrue(Safety.isPrivate("fc00::1"))
        XCTAssertFalse(Safety.isPrivate("fccdn.com")); XCTAssertFalse(Safety.isPrivate("1.1.1.1"))
        XCTAssertNil(CIDR("#")); XCTAssertTrue(try XCTUnwrap(CIDR("10.0.0.0/8")).contains(try XCTUnwrap(IPAddress("10.2.3.4"))))
        let real = Blocklist(String(decoding: try fixture("blocklist.txt"), as: UTF8.self)); XCTAssertGreaterThan(real.count, 100)
        let block = Blocklist("#\n1.2.3.0/24\n1.2.3.0/25\n")
        XCTAssertTrue(block.contains(try XCTUnwrap(IPAddress("1.2.3.4"))))
        XCTAssertFalse(block.contains(try XCTUnwrap(IPAddress("1.2.4.4"))))
        XCTAssertFalse(Safety.passes(try XCTUnwrap(Parser.parse("vless://id@127.0.0.1:443?security=tls")), settings: Settings()))
        XCTAssertTrue(Safety.passes(try XCTUnwrap(Parser.parse("ss://aes-256-gcm:pass@example.net:8388")), settings: Settings()))
    }
    func testCanonicalIdentityAndJSONGuard() {
        XCTAssertEqual(Canonical.endpointKey(["a": 1, "b": 2]), Canonical.endpointKey(["b": 2, "a": 1]))
        XCTAssertEqual(Canonical.stringify(["z": "/foo", "a": "hello\n"]), #"{"a":"hello\n","z":"/foo"}"#)
        XCTAssertFalse(Canonical.jsonDepthValid(Data((String(repeating: "[", count: 200) + "1" + String(repeating: "]", count: 200)).utf8)))
    }
    func testSitesAndRank() {
        let sites = Site.parse("One Site | https://example.com | Example\nBad | file:///etc/passwd | test")
        XCTAssertEqual(sites.count, 1); XCTAssertEqual(sites.first?.key, "one_site"); XCTAssertEqual(sites.first?.match, "example")
        let now: Int64 = 9 * 60 * 60 * 1000
        let seen: Set<String> = ["works", "recent", "old", "dead"]
        let status = ["works":"works", "dead":"dead"], failed: [String:Int64] = ["recent":now, "old":0, "dead":now]
        XCTAssertEqual(Ordering.rank(id: "fresh", seen: seen, statuses: status, failed: failed, now: now), 0)
        XCTAssertEqual(Ordering.rank(id: "works", seen: seen, statuses: status, failed: failed, now: now), 1)
        XCTAssertEqual(Ordering.rank(id: "old", seen: seen, statuses: status, failed: failed, now: now), 2)
        XCTAssertEqual(Ordering.rank(id: "dead", seen: seen, statuses: status, failed: failed, now: now), 3)
        XCTAssertEqual(Ordering.rank(id: "recent", seen: seen, statuses: status, failed: failed, now: now), 4)
    }
    func testPortabilityAgainstRealAndroidOracle() throws {
        let records = try XCTUnwrap(JSONSerialization.jsonObject(with: fixture("android-oracle.json")) as? [[String:Any]])
        XCTAssertGreaterThan(records.count, 2000)
        var mismatches: [String] = []
        for (i, item) in records.enumerated() {
            let link = try XCTUnwrap(item["link"] as? String), referenceValid = item["valid"] as? Bool ?? false
            let actual = Parser.parse(link)
            if (actual != nil) != referenceValid { mismatches.append("\(i): parse mismatch"); continue }
            if let actual, let id = item["id"] as? String {
                if actual.id != id { mismatches.append("\(i): id \(actual.id) != \(id)") }
                if Safety.passes(actual, settings: Settings()) != (item["safe"] as? Bool ?? false) { mismatches.append("\(i): safety mismatch") }
            }
        }
        XCTAssertTrue(mismatches.isEmpty, "\(mismatches.count) mismatches; first: \(mismatches.prefix(15).joined(separator: ", "))")
    }
    func testWeightedInterleaveAndCap() throws {
        let template = try XCTUnwrap(Parser.parse("vless://id@example.com:443?security=tls"))
        func configs(_ source: String, _ n: Int) -> [Config] {
            (0..<n).map { _ in var c = template; c.source = source; return c }
        }
        let pool = configs("A", 30) + configs("B", 10) + configs("C", 10)
        let mixed = Ordering.interleave(pool, sourceOrder: ["A", "B", "C"])
        XCTAssertEqual(mixed.count, pool.count)
        XCTAssertEqual(mixed.prefix(3).map(\.source), ["A", "A", "A"])
        XCTAssertEqual(mixed[3].source, "B")
        let capped = Ordering.capDominantSource(configs("A", 100) + configs("B", 20) + configs("C", 20), limit: 20)
        XCTAssertEqual(capped.count, 20); XCTAssertEqual(capped.filter { $0.source == "A" }.count, 10)
        XCTAssertEqual(Ordering.capDominantSource(configs("only", 30), limit: 20).count, 20)
    }
    func testAndroidRegressionCasesAndUserMarks() throws {
        XCTAssertNotNil(Parser.parse("vless://id@example.com"))
        XCTAssertNil(Parser.parse("vless://id@example.com:abc"))
        XCTAssertNil(Parser.parse("vless://id@exa mple.com:443"))
        XCTAssertNotNil(Parser.parse("vless://id@[2001:db8::1]:443?security=tls"))
        XCTAssertNil(Parser.parse("vless://id@example.com:443?security=reality"))
        XCTAssertNil(Parser.parse("vless://id@example.com:443?security=tls&type=kcp"))
        var marked = try XCTUnwrap(Parser.parse("vless://id@example.com:443?security=tls"))
        marked.status = "dead"; marked.passed = true
        XCTAssertEqual(marked.status, "dead")
        XCTAssertTrue(marked.passed)
        let a = try XCTUnwrap(Parser.parse("vless://id@example.com:443?security=tls"))
        let b = try XCTUnwrap(Parser.parse("vless://other@example.com:443?security=tls"))
        XCTAssertEqual(a.id.count, 8); XCTAssertNotEqual(a.id, b.id)
    }
}
