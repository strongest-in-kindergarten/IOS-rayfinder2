import Foundation

public enum Parser {
    public static func decode64(_ value: String) -> Data? {
        guard value.utf8.count <= 4 * 1024 * 1024 else { return nil }
        var s = value.filter { !$0.isWhitespace }.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        guard !s.isEmpty, s.count % 4 != 1 else { return nil }
        s += String(repeating: "=", count: (4 - s.count % 4) % 4)
        return Data(base64Encoded: s)
    }
    // Parsing is distinct from Safety.passes: unencrypted candidates can be parsed and
    // then filtered, as in the Android core.
    public static func parse(_ link: String, settings: Settings = Settings()) -> Config? {
        guard link.utf16.count <= 3000, let delimiter = link.range(of: "://") else { return nil }
        var proto = String(link[..<delimiter.lowerBound]).lowercased()
        var value = String(link[delimiter.upperBound...])
        let mislabeled = proto == "ss" && (value.lowercased().contains("pbk=") || value.lowercased().contains("security=tls") || value.lowercased().contains("security=reality"))
        if mislabeled { proto = "vless" }
        var host = "", port = 0, credential = "", method = "", q = [String:String]()
        if proto == "vmess" {
            guard let data = decode64(value), data.count <= 16_384, Canonical.jsonDepthValid(data),
                  let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { return nil }
            func field(_ key: String) -> String { obj[key].map { "\($0)" } ?? "" }
            host = field("add").trimmingCharacters(in: .whitespaces); port = Int(field("port")) ?? 0; credential = field("id")
            q = ["type": field("net"), "security": field("tls"), "host": field("host"), "path": field("path"), "sni": field("sni"), "fp": field("fp"), "alpn": field("alpn"), "aid": field("aid"), "vmessSecurity": field("scy"), "headertype": field("type"), "allowinsecure": field("allowInsecure")]
        } else {
            if proto == "ss", !value.contains("@") {
                let body = (value.components(separatedBy: "#").first ?? value).components(separatedBy: "?").first ?? ""
                guard let data = decode64(body), let decoded = String(data: data, encoding: .utf8) else { return nil }
                value = decoded
            }
            guard let parts = URLComponents(string: "\(proto)://\(value)"), parts.host != nil else { return nil }
            // Foundation decodes IDNA hostnames into Unicode; Android keeps the literal
            // ASCII authority. Preserve it to keep outbound identity and DNS behavior stable.
            let authority = value.components(separatedBy: CharacterSet(charactersIn: "/?#")).first ?? ""
            let hostPort = authority.components(separatedBy: "@").last ?? ""
            if hostPort.hasPrefix("["), let close = hostPort.firstIndex(of: "]") {
                host = String(hostPort[hostPort.index(after: hostPort.startIndex)..<close])
            } else if let colon = hostPort.lastIndex(of: ":") { host = String(hostPort[..<colon]) }
            else { host = hostPort }
            credential = parts.percentEncodedUser?.removingPercentEncoding ?? ""
            if proto == "ss", let pass = parts.percentEncodedPassword?.removingPercentEncoding { credential += ":" + pass }
            // Android's URLDecoder treats '+' as space in query values, while
            // URLComponents.queryItems preserves it. Decode query pairs explicitly.
            for pair in (parts.percentEncodedQuery ?? "").components(separatedBy: "&") where !pair.isEmpty {
                let kv = pair.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
                func decode(_ value: Substring) -> String { let raw = String(value).replacingOccurrences(of: "+", with: " "); return raw.removingPercentEncoding ?? raw }
                q[decode(kv[0]).lowercased()] = kv.count > 1 ? decode(kv[1]) : ""
            }
            if let p = parts.port { port = p }
            else {
                // Absent port defaults to 443 for URL-style links, but an explicitly empty or
                // malformed port is rejected instead of silently turning into port 443.
                let authority = value.components(separatedBy: CharacterSet(charactersIn: "/?#")).first ?? ""
                let hp = authority.components(separatedBy: "@").last ?? ""
                let explicit = hp.hasPrefix("[") ? (hp.split(separator: "]", omittingEmptySubsequences: false).last ?? "").hasPrefix(":") : hp.contains(":")
                guard proto != "ss", !explicit else { return nil }; port = 443
            }
            if proto == "ss" {
                guard q["plugin"] == nil else { return nil }
                if !credential.contains(":"), let d = decode64(credential), let decoded = String(data: d, encoding: .utf8) { credential = decoded }
                guard let colon = credential.firstIndex(of: ":") else { return nil }
                method = String(credential[..<colon]).lowercased(); credential = String(credential[credential.index(after: colon)...])
            }
        }
        guard !host.isEmpty, host.count <= 253, host != ".", !host.hasPrefix("."), !host.hasSuffix("."), (1...65535).contains(port), !credential.isEmpty,
              host.unicodeScalars.allSatisfy({ $0.value > 32 && $0.value < 127 && !"\"'`<>\\^|{}[]()".unicodeScalars.contains($0) }) else { return nil }
        var network = (q["type"] ?? "tcp").lowercased(); if network.isEmpty || network == "raw" { network = "tcp" }; if network == "splithttp" { network = "xhttp" }
        guard ["tcp", "ws", "grpc", "xhttp", "httpupgrade"].contains(network), !(network == "tcp" && q["headertype"]?.lowercased() == "http") else { return nil }
        var security = (q["security"] ?? "").lowercased(); if security.isEmpty { security = "none" }
        guard ["none", "tls", "reality"].contains(security) else { return nil }
        let insecure = ["1", "true", "yes"].contains((q["allowinsecure"] ?? q["insecure"] ?? "").lowercased())
        if security == "tls" && insecure && !settings.allowInsecure { return nil }
        let h = q["host"] ?? "", path = q["path"].flatMap { $0.isEmpty ? nil : $0 } ?? "/"
        var stream: [String: Any] = ["network": network]
        if security == "tls" {
            var tls: [String: Any] = ["serverName": q["sni"].flatMap { $0.isEmpty ? nil : $0 } ?? h]
            if insecure { tls["allowInsecure"] = true }
            if let a = q["alpn"], !a.isEmpty { tls["alpn"] = a.components(separatedBy: ",") }
            if let fp = q["fp"], !fp.isEmpty { tls["fingerprint"] = fp }
            stream["security"] = "tls"; stream["tlsSettings"] = tls
        } else if security == "reality" {
            guard let key = q["pbk"], !key.isEmpty else { return nil }
            stream["security"] = "reality"
            stream["realitySettings"] = ["serverName": q["sni"] ?? "", "fingerprint": q["fp"].flatMap { $0.isEmpty ? nil : $0 } ?? "chrome", "publicKey": key, "shortId": q["sid"] ?? "", "spiderX": q["spx"] ?? ""]
        }
        switch network {
        case "ws":
            var ws: [String: Any] = ["path": path]; if !h.isEmpty { ws["headers"] = ["Host": h] }; stream["wsSettings"] = ws
        case "httpupgrade":
            var http: [String: Any] = ["path": path]; if !h.isEmpty { http["host"] = h }; stream["httpupgradeSettings"] = http
        case "grpc": stream["grpcSettings"] = ["serviceName": q["servicename"]?.isEmpty == false ? q["servicename"]! : (q["path"] ?? "")]
        case "xhttp":
            var x: [String: Any] = ["path": path]; if !h.isEmpty { x["host"] = h }; if let mode = q["mode"], !mode.isEmpty { x["mode"] = mode }
            if let e = q["extra"], !e.isEmpty { guard let d = e.data(using: .utf8), d.count <= 16_384, Canonical.jsonDepthValid(d), let o = try? JSONSerialization.jsonObject(with: d, options: [.fragmentsAllowed]) else { return nil }; x["extra"] = o }
            stream["xhttpSettings"] = x
        default: break
        }
        var ob: [String: Any] = ["protocol": proto, "streamSettings": stream]
        switch proto {
        case "vless":
            var user: [String: Any] = ["id": credential, "encryption": q["encryption"].flatMap { $0.isEmpty ? nil : $0 } ?? "none"]
            if network == "tcp", security != "none", let flow = q["flow"], !flow.isEmpty { user["flow"] = flow }
            ob["settings"] = ["vnext": [["address": host, "port": port, "users": [user]]]]
        case "vmess": ob["settings"] = ["vnext": [["address": host, "port": port, "users": [["id": credential, "security": q["vmessSecurity"].flatMap { $0.isEmpty ? nil : $0 } ?? "auto", "alterId": Int(q["aid"] ?? "") ?? 0]]]]]
        case "trojan": ob["settings"] = ["servers": [["address": host, "port": port, "password": credential]]]
        case "ss":
            guard ["aes-128-gcm", "aes-256-gcm", "chacha20-poly1305", "chacha20-ietf-poly1305", "xchacha20-poly1305", "xchacha20-ietf-poly1305", "none", "plain", "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305"].contains(method) else { return nil }
            ob["protocol"] = "shadowsocks"; ob["settings"] = ["servers": [["address": host, "port": port, "method": method, "password": credential]]]
        default: return nil
        }
        return Config(link: mislabeled ? "vless://" + value : link, proto: proto, host: host, port: port, outbound: ob)
    }
}
