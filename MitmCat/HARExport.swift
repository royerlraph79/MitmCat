import Foundation

/// Builds a HAR 1.2 archive from captures. Bodies are large and live only in
/// the proxy's spool, so the caller passes a `bodyProvider` that fetches them
/// while the tunnel is up; when it is nil or returns nil, the 16 KiB preview is
/// used and the entry is marked truncated. Conventions follow mitmproxy's
/// savehar addon: reused connections report connect/ssl as -1, failed requests
/// use status 0 with `_error`, and bodies are stored base64 so binary and
/// still-compressed payloads survive losslessly.
struct HARExport {
    typealias BodyProvider = (Int64, String) async -> Data?

    let creatorVersion: String
    var bodyProvider: BodyProvider?

    init(creatorVersion: String = "1.0", bodyProvider: BodyProvider? = nil) {
        self.creatorVersion = creatorVersion
        self.bodyProvider = bodyProvider
    }

    func data(for captures: [Capture]) async -> Data {
        var entries: [[String: Any]] = []
        entries.reserveCapacity(captures.count)
        // Oldest first reads naturally in a HAR viewer.
        for capture in captures.sorted(by: { $0.id < $1.id }) {
            entries.append(await entry(for: capture))
        }
        let log: [String: Any] = [
            "version": "1.2",
            "creator": ["name": "MitmCat", "version": creatorVersion],
            "pages": [],
            "entries": entries,
        ]
        let root: [String: Any] = ["log": log]
        let options: JSONSerialization.WritingOptions = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        return (try? JSONSerialization.data(withJSONObject: root, options: options)) ?? Data()
    }

    // MARK: - Entry

    private func entry(for c: Capture) async -> [String: Any] {
        var entry: [String: Any] = [
            "startedDateTime": c.startedAt ?? c.time,
            "time": totalTime(c),
            "request": await request(for: c),
            "response": await response(for: c),
            "cache": [:],
            "timings": timings(c),
        ]
        if let addr = c.serverAddress, let ip = addr.split(separator: ":").dropLast().joined(separator: ":").nilIfEmpty {
            entry["serverIPAddress"] = ip
        }
        if let error = c.error, !error.isEmpty {
            entry["_error"] = error
        }
        if let phase = c.errorPhase, !phase.isEmpty {
            entry["_errorPhase"] = phase
        }
        if let note = c.note, !note.isEmpty {
            entry["_note"] = note
        }
        if let owner = CountryResolver.ownerCode(for: c), !owner.isEmpty {
            entry["_ownerRegion"] = owner
        }
        let profiles = CountryResolver.profiles(for: c).filter { !$0.code.isEmpty }
        if !profiles.isEmpty {
            entry["_profiles"] = profiles.map {
                [
                    "uid": $0.uid,
                    "uniqueId": $0.uniqueID,
                    "nickname": $0.nickname,
                    "region": $0.code,
                    "country": CountryResolver.countryName($0.code),
                ]
            }
        }
        let pois = CountryResolver.pois(for: c)
        if !pois.isEmpty {
            entry["_pois"] = pois.map {
                [
                    "name": $0.name,
                    "city": $0.city,
                    "province": $0.province,
                    "country": $0.country,
                    "lat": $0.lat,
                    "lng": $0.lng,
                    "authorUid": $0.authorUID,
                    "authorUniqueId": $0.authorUniqueID,
                ]
            }
        }
        if let tls = c.tls {
            entry["_tls"] = tlsDictionary(tls)
        }
        if c.isConnectionEvent {
            entry["_connectionEvent"] = true
        }
        if let messages = await webSocketMessages(for: c) {
            entry["_webSocketMessages"] = messages
        }
        return entry
    }

    private func request(for c: Capture) async -> [String: Any] {
        let components = URLComponents(string: c.fullURL)
        var request: [String: Any] = [
            "method": c.method,
            "url": c.fullURL,
            "httpVersion": c.clientHttpVersion ?? c.httpVersion ?? "HTTP/1.1",
            "headers": headerList(c.reqHeaders),
            "queryString": queryList(components),
            "cookies": requestCookies(c.reqHeaders),
            "headersSize": -1,
            "bodySize": c.reqSize,
        ]
        if let post = await postData(for: c) {
            request["postData"] = post
        }
        return request
    }

    private func response(for c: Capture) async -> [String: Any] {
        let content = await content(for: c)
        var response: [String: Any] = [
            "status": c.status,
            "statusText": c.statusText ?? "",
            "httpVersion": c.httpVersion ?? "HTTP/1.1",
            "headers": headerList(c.respHeaders),
            "cookies": responseCookies(c.respHeaders),
            "content": content,
            "redirectURL": headerValue("location", c.respHeaders) ?? "",
            "headersSize": -1,
            "bodySize": c.respSize,
        ]
        if let trailers = c.respTrailers, !trailers.isEmpty {
            response["_trailers"] = headerList(trailers)
        }
        return response
    }

    // MARK: - Bodies

    private func postData(for c: Capture) async -> [String: Any]? {
        guard let info = c.reqBody else { return nil } // no request body at all
        let mime = headerValue("content-type", c.reqHeaders) ?? "application/octet-stream"
        var post: [String: Any] = ["mimeType": mime]
        if let (text, encoding, truncated) = await bodyText(id: c.id, part: "req", info: info, preview: c.reqPreview) {
            post["text"] = text
            if let encoding { post["encoding"] = encoding }
            if truncated { post["_truncated"] = true }
        } else {
            post["text"] = "" // captured empty body: keep it as an empty string
        }
        return post
    }

    private func content(for c: Capture) async -> [String: Any] {
        let mime = headerValue("content-type", c.respHeaders) ?? ""
        var content: [String: Any] = ["size": c.respSize, "mimeType": mime]
        guard let info = c.respBody else {
            content["size"] = 0
            return content
        }
        if let (text, encoding, truncated) = await bodyText(id: c.id, part: "resp", info: info, preview: c.respPreview) {
            content["text"] = text
            if let encoding { content["encoding"] = encoding }
            if truncated { content["_truncated"] = true }
            // The body is stored exactly as it arrived, so any Content-Encoding
            // is still applied; flag it so consumers do not expect plain text.
            if let enc = headerValue("content-encoding", c.respHeaders), !enc.isEmpty {
                content["_contentEncoding"] = enc
            }
        } else {
            content["text"] = ""
        }
        return content
    }

    /// Returns (text, encoding, truncated). Prefers the full spooled body as
    /// base64; otherwise derives text from the preview.
    private func bodyText(id: Int64, part: String, info: Capture.BodyInfo, preview: String) async -> (String, String?, Bool)? {
        if info.stored, let provider = bodyProvider, let data = await provider(id, part), !data.isEmpty {
            return (data.base64EncodedString(), "base64", info.truncated ?? false)
        }
        if preview.isEmpty {
            return info.captured == 0 && !(info.truncated ?? false) ? ("", nil, false) : nil
        }
        if Capture.isBinaryPreview(preview), let marker = preview.range(of: "base64:") {
            return (String(preview[marker.upperBound...]), "base64", true)
        }
        let truncated = preview.hasSuffix("...[truncated]")
        return (preview, nil, truncated)
    }

    private func webSocketMessages(for c: Capture) async -> [[String: Any]]? {
        guard c.status == 101, let provider = bodyProvider,
              let data = await provider(c.id, "ws"), !data.isEmpty else { return nil }
        var out: [[String: Any]] = []
        for line in String(decoding: data, as: UTF8.self).split(separator: "\n") {
            guard let obj = try? JSONSerialization.jsonObject(with: Data(line.utf8)) as? [String: Any] else { continue }
            out.append(obj)
        }
        return out.isEmpty ? nil : out
    }

    // MARK: - Headers, cookies, query, timings

    private func headerList(_ headers: [String: [String]]) -> [[String: String]] {
        headers.keys.sorted { $0.localizedCaseInsensitiveCompare($1) == .orderedAscending }.flatMap { key in
            (headers[key] ?? []).map { ["name": key, "value": $0] }
        }
    }

    private func headerValue(_ name: String, _ headers: [String: [String]]) -> String? {
        let target = name.lowercased()
        for (key, values) in headers where key.lowercased() == target {
            return values.first
        }
        return nil
    }

    private func queryList(_ components: URLComponents?) -> [[String: String]] {
        (components?.queryItems ?? []).map { ["name": $0.name, "value": $0.value ?? ""] }
    }

    private func requestCookies(_ headers: [String: [String]]) -> [[String: Any]] {
        guard let raw = headerValue("cookie", headers) else { return [] }
        return raw.split(separator: ";").compactMap { pair in
            let kv = pair.split(separator: "=", maxSplits: 1)
            guard let name = kv.first?.trimmingCharacters(in: .whitespaces), !name.isEmpty else { return nil }
            return ["name": name, "value": kv.count > 1 ? String(kv[1]) : ""]
        }
    }

    private func responseCookies(_ headers: [String: [String]]) -> [[String: Any]] {
        var cookies: [[String: Any]] = []
        for (key, values) in headers where key.lowercased() == "set-cookie" {
            for value in values {
                let segments = value.split(separator: ";")
                guard let first = segments.first else { continue }
                let kv = first.split(separator: "=", maxSplits: 1)
                guard let name = kv.first?.trimmingCharacters(in: .whitespaces), !name.isEmpty else { continue }
                var cookie: [String: Any] = ["name": name, "value": kv.count > 1 ? String(kv[1]) : ""]
                for attr in segments.dropFirst() {
                    let parts = attr.split(separator: "=", maxSplits: 1)
                    let an = parts[0].trimmingCharacters(in: .whitespaces).lowercased()
                    let av = parts.count > 1 ? String(parts[1]) : ""
                    switch an {
                    case "path": cookie["path"] = av
                    case "domain": cookie["domain"] = av
                    case "expires": cookie["expires"] = av
                    case "httponly": cookie["httpOnly"] = true
                    case "secure": cookie["secure"] = true
                    default: break
                    }
                }
                cookies.append(cookie)
            }
        }
        return cookies
    }

    private func timings(_ c: Capture) -> [String: Any] {
        guard let t = c.timings else {
            return ["send": 0, "wait": 0, "receive": 0, "blocked": -1, "dns": -1, "connect": -1, "ssl": -1]
        }
        return [
            "blocked": t.blocked, "dns": t.dns, "connect": t.connect,
            "ssl": t.ssl, "send": t.send, "wait": t.wait, "receive": t.receive,
        ]
    }

    /// HAR `time` is the sum of the non-negative phases. ssl is part of connect,
    /// so it is not added again.
    private func totalTime(_ c: Capture) -> Double {
        guard let t = c.timings else { return Double(c.durationMs) }
        return [t.blocked, t.dns, t.connect, t.send, t.wait, t.receive].filter { $0 >= 0 }.reduce(0, +)
    }

    private func tlsDictionary(_ tls: Capture.TLSInfo) -> [String: Any] {
        var d: [String: Any] = [:]
        if let v = tls.sni { d["sni"] = v }
        if let v = tls.certificate { d["certificate"] = v }
        if let v = tls.clientVersion { d["clientVersion"] = v }
        if let v = tls.clientCipher { d["clientCipher"] = v }
        if let v = tls.clientAlpn, !v.isEmpty { d["clientAlpn"] = v }
        if let v = tls.serverVersion { d["serverVersion"] = v }
        if let v = tls.serverCipher { d["serverCipher"] = v }
        if let v = tls.serverAlpn, !v.isEmpty { d["serverAlpn"] = v }
        if let v = tls.alert { d["alert"] = v }
        return d
    }
}

private extension String {
    var nilIfEmpty: String? { isEmpty ? nil : self }
}
