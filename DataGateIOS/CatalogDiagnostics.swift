import Foundation
import NetworkExtension

/// Host-app events for catalog sessions only. Never pass extension logs, addresses or credentials.
@MainActor
final class CatalogDiagnostics {
    private static let sender: ReportSender = {
        #if os(macOS)
        let base = (try? AppConfig.load()).flatMap { URL(string: $0.apiBaseUrl) }
        #else
        let base: URL? = APIConfig.diagnosticsBaseURL
        #endif
        let sender = ReportSender(base: base)
        Task { await sender.run() }
        return sender
    }()
    private var session: UUID?
    private var attempt: UUID?
    private var sequence = 0
    private var sample = 0.0
    private var connection: [String: Any] = [:]
    private var connectedAt: TimeInterval?
    private var reconnecting = false
    private var cycle = CatalogRetryCycle()
    private var replacement: (from: Int, to: Int)?

    func retryPolicy() async -> CatalogRetryPolicy? {
        guard let id = session, connection["selectionMode"] as? String == "Automatic",
              let policy = await Self.sender.retryPolicy(), session == id, connectedAt == nil else { return nil }
        return policy
    }

    func eligibleToRestart(_ policy: CatalogRetryPolicy) async -> Bool {
        guard await retryPolicy() == policy, !Task.isCancelled else { return false }
        return !cycle.expired(policy, now: ProcessInfo.processInfo.systemUptime)
    }

    func retryTarget(_ policy: CatalogRetryPolicy, eligible: [Int]) -> Int? {
        guard let current = connection["serverId"] as? Int, session != nil, connectedAt == nil else { return nil }
        event("ConnectionAttemptFailed", "VpnHandshakeTimeout")
        if let replacement, replacement.from != replacement.to { event("FailoverFailed", "VpnHandshakeTimeout") }
        replacement = nil
        switch cycle.next(current: current, eligible: eligible, policy: policy, now: ProcessInfo.processInfo.systemUptime) {
        case .retry(let id):
            replacement = (current, id)
            event(current == id ? "ReconnectStarted" : "FailoverStarted")
            return id
        case .exhausted: finish("RecoveryBudgetExhausted", "RecoveryBudgetExhausted")
        case .allFailed: finish("AllServersFailed", "AllServersFailed")
        case .unavailable: finish("NoEligibleServers", "NoEligibleServers")
        }
        return nil
    }

    init() { _ = Self.sender }

    func begin(automatic: Bool) {
        cancel()
        cycle = CatalogRetryCycle()
        replacement = nil
        session = UUID()
        sequence = 0
        attempt = nil
        reconnecting = false
        sample = Double.random(in: 0..<1)
        connection = ["selectionMode": automatic ? "Automatic" : "Manual"]
        event("ConnectionRequested")
    }

    func selected(_ id: Int?, xray: Bool) {
        guard session != nil else { return }
        attempt = UUID()
        connection["serverId"] = id
        connection["protocol"] = xray ? "Xray" : "OpenVPN"
        event("ConnectionAttemptStarted")
    }

    func observe(_ status: NEVPNStatus) {
        guard session != nil, attempt != nil else { return }
        switch status {
        case .connected where connectedAt == nil:
            event(reconnecting ? "ReconnectSucceeded" : "ConnectionEstablished")
            if let replacement {
                event(replacement.from == replacement.to ? "ReconnectSucceeded" : "FailoverSucceeded")
                self.replacement = nil
            }
            connectedAt = ProcessInfo.processInfo.systemUptime
            reconnecting = false
        case .reasserting where connectedAt != nil:
            event("ConnectionLost", "Unknown")
            connectedAt = nil
            reconnecting = true
            event("ReconnectStarted")
        case .invalid, .disconnected:
            if connectedAt != nil { finish("ConnectionLost", "Unknown") }
            else if reconnecting { finish("ConnectionFailed", "Unknown") }
        default: break
        }
    }

    func cancel() {
        finish(connectedAt == nil ? "UserCancelled" : "UserDisconnected", "UserCancelled")
    }

    func finish(_ type: String, _ reason: String) {
        event(type, reason)
        session = nil
        connectedAt = nil
    }

    private func event(_ type: String, _ reason: String? = nil) {
        guard let session else { return }
        #if os(macOS)
        let platform = "macOS"
        #else
        let platform = "iOS"
        #endif
        sequence += 1
        var info = connection
        if let connectedAt {
            info["connectedDurationMs"] = Int((ProcessInfo.processInfo.systemUptime - connectedAt) * 1000)
        }
        let id = UUID()
        var report: [String: Any] = [
            "schemaVersion": 1, "reportId": id.uuidString, "connectionSessionId": session.uuidString,
            "sequenceNumber": sequence, "occurredAtUtc": ISO8601DateFormatter().string(from: Date()),
            "eventType": type, "connection": info,
            "client": ["platform": platform, "version": ClientIdentity.clientVersion,
                       "osVersion": String(ProcessInfo.processInfo.operatingSystemVersionString.prefix(64))]
        ]
        if let replacement, replacement.from != replacement.to {
            report["recovery"] = ["originalServerId": replacement.from, "newServerId": replacement.to,
                                  "recovered": type == "FailoverSucceeded"] as [String: Any]
        }
        if let attempt { report["attemptId"] = attempt.uuidString }
        if let reason { report["failure"] = ["reason": reason, "userInitiated": reason == "UserCancelled"] as [String: Any] }
        guard let data = try? JSONSerialization.data(withJSONObject: report) else { return }
        let failure = reason != nil && reason != "UserCancelled"
        Task { [sample] in await Self.sender.enqueue(data, id: id, failure: failure, sample: sample) }
    }
}

private nonisolated final class NoDiagnosticRedirect: NSObject, URLSessionTaskDelegate {
    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) {
        completionHandler(nil)
    }
}

private actor ReportSender {
    private nonisolated struct Policy: Decodable, Sendable {
        let schemaVersion, policyCacheSeconds: Int
        let diagnosticsEnabled, failureReportsEnabled, connectionReportsEnabled: Bool
        let successfulSessionSampleRate: Double
    }
    private let api: URL?
    private let directory: URL?
    private let http: URLSession
    private var policy: Policy?
    private var recovery: CatalogRetryPolicy?
    func retryPolicy() -> CatalogRetryPolicy? {
        guard policy != nil, refresh > Date(), let recovery, recovery.valid else { return nil }
        return recovery
    }
    private var refresh = Date.distantPast
    private var retry = Date.distantPast
    private var delay = 30
    private var failuresUntil = Date.distantPast
    private var consentFile: URL? { directory?.appendingPathComponent("failure-consent") }

    private func allowOfflineFailures(_ allowed: Bool) {
        failuresUntil = .distantPast
        guard let file = consentFile else { return }
        try? FileManager.default.removeItem(at: file)
        if allowed {
            failuresUntil = Date().addingTimeInterval(604800)
            try? Data(ClientIdentity.clientVersion.utf8).write(to: file, options: .atomic)
        }
    }

    init(base: URL?) {
        let config = URLSessionConfiguration.ephemeral
        config.httpShouldSetCookies = false
        config.urlCredentialStorage = nil
        config.urlCache = nil
        config.timeoutIntervalForResource = 10
        http = URLSession(configuration: config, delegate: NoDiagnosticRedirect(), delegateQueue: nil)
        guard let base, base.scheme == "https", let host = base.host, base.user == nil, base.password == nil,
              let root = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first else {
            api = nil
            directory = nil
            return
        }
        api = base.appendingPathComponent("api/v1/client-diagnostics")
        directory = root.appendingPathComponent("CatalogDiagnostics/\(host)-\(base.port ?? 443)", isDirectory: true)
    }

    private func files() -> [URL] {
        let fm = FileManager.default
        guard let directory, let urls = try? fm.contentsOfDirectory(at: directory,
            includingPropertiesForKeys: [.contentModificationDateKey, .fileSizeKey, .isRegularFileKey]) else { return [] }
        var entries: [(URL, Date, Int)] = []
        for url in urls where url.pathExtension == "json" {
            guard let meta = try? url.resourceValues(forKeys: [.contentModificationDateKey, .fileSizeKey, .isRegularFileKey]),
                  meta.isRegularFile == true, let date = meta.contentModificationDate, let size = meta.fileSize else { continue }
            entries.append((url, date, size))
        }
        var result: [URL] = []
        var bytes = 0
        for (url, date, size) in entries.sorted(by: { $0.1 > $1.1 }) {
            if size > 32768 || date.timeIntervalSinceNow < -2592000 || result.count >= 500 || bytes + size > 1048576 {
                try? fm.removeItem(at: url)
            } else {
                bytes += size
                result.append(url)
            }
        }
        return result
    }

    func enqueue(_ data: Data, id: UUID, failure: Bool, sample: Double) {
        guard let directory else { return }
        if failure {
            guard failuresUntil > Date() else { return }
        } else {
            guard let policy, refresh > Date(), policy.connectionReportsEnabled,
                  sample < policy.successfulSessionSampleRate else { return }
        }
        try? data.write(to: directory.appendingPathComponent(id.uuidString + ".json"), options: .atomic)
        _ = files()
    }

    private func disable(seconds: Int) {
        policy = nil
        allowOfflineFailures(false)
        refresh = Date().addingTimeInterval(Double(seconds))
        for url in files() { try? FileManager.default.removeItem(at: url) }
    }

    func run() async {
        guard var root = directory else { return }
        do {
            try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
            var values = URLResourceValues()
            values.isExcludedFromBackup = true
            try root.setResourceValues(values)
        } catch { return }
        if let file = consentFile, let version = try? String(contentsOf: file, encoding: .utf8),
           version == ClientIdentity.clientVersion, let attrs = try? file.resourceValues(forKeys: [.contentModificationDateKey]),
           let saved = attrs.contentModificationDate, saved <= Date() {
            failuresUntil = saved.addingTimeInterval(604800)
        }
        while !Task.isCancelled {
            await tick()
            try? await Task.sleep(nanoseconds: 5_000_000_000)
        }
    }

    private func tick() async {
        guard let api else { return }
        let fetch = refresh <= Date()
        var request = URLRequest(url: api.appendingPathComponent(fetch ? "policy" : "ingest"))
        request.setValue(ClientIdentity.clientName, forHTTPHeaderField: ClientIdentity.nameHeader)
        request.setValue(ClientIdentity.clientVersion, forHTTPHeaderField: ClientIdentity.versionHeader)
        var file: URL?
        if fetch {
            policy = nil
            refresh = Date().addingTimeInterval(900)
        } else {
            guard policy != nil, retry <= Date(), let url = files().last else { return }
            guard let data = try? Data(contentsOf: url), (try? JSONSerialization.jsonObject(with: data)) is [String: Any] else {
                try? FileManager.default.removeItem(at: url)
                return
            }
            file = url
            request.httpMethod = "POST"
            request.httpBody = data
            request.setValue("application/json", forHTTPHeaderField: "Content-Type")
            retry = Date().addingTimeInterval(Double(delay))
            delay = min(delay * 2, 900)
        }
        guard let (data, response) = try? await http.data(for: request),
              let result = response as? HTTPURLResponse, data.count <= 65536 else { return }
        let code = result.statusCode
        if [401, 403, 404].contains(code) { disable(seconds: 86400); return }
        if let seconds = Int(result.value(forHTTPHeaderField: "Retry-After") ?? ""), (1...86400).contains(seconds) {
            if fetch { refresh = Date().addingTimeInterval(Double(seconds)) }
            else { retry = Date().addingTimeInterval(Double(seconds)) }
        }
        if fetch {
            guard code == 200 else { return }
            allowOfflineFailures(false)
            guard let value = try? JSONDecoder().decode(Policy.self, from: data),
                  value.schemaVersion == 1, (60...86400).contains(value.policyCacheSeconds),
                  (0...1).contains(value.successfulSessionSampleRate) else { return }
            guard value.diagnosticsEnabled else { disable(seconds: value.policyCacheSeconds); return }
            allowOfflineFailures(value.failureReportsEnabled)
            recovery = try? JSONDecoder().decode(CatalogRetryPolicy.self, from: data)
            policy = value
            refresh = Date().addingTimeInterval(Double(value.policyCacheSeconds))
        } else if let file {
            let body = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
            let status = body?["status"] as? String ?? ""
            if code == 200 && status == "Disabled" { disable(seconds: policy?.policyCacheSeconds ?? 3600); return }
            let matches = (body?["reportId"] as? String)?.uppercased() == file.deletingPathExtension().lastPathComponent
            if (code == 200 && matches && ["Accepted", "Duplicate"].contains(status)) ||
                (code == 400 && matches && status == "Rejected") || code == 413 {
                try? FileManager.default.removeItem(at: file)
                retry = .distantPast
                delay = 30
            }
        }
    }
}

nonisolated struct CatalogRetryPolicy: Decodable, Equatable, Sendable {
    let automaticFailoverEnabled: Bool
    let vpnHandshakeTimeoutMs, sameServerRetryCount, maxAlternativeServers, maxRecoveryDurationSeconds: Int

    var valid: Bool {
        automaticFailoverEnabled && (1000...120000).contains(vpnHandshakeTimeoutMs)
            && (0...10).contains(sameServerRetryCount) && (1...10).contains(maxAlternativeServers)
            && (5...600).contains(maxRecoveryDurationSeconds)
    }
}

nonisolated struct CatalogRetryCycle {
    private var original: Int?
    private var retries = 0
    private var alternatives = Set<Int>()
    private var started: TimeInterval?
    enum Decision: Equatable {
        case retry(Int), exhausted, allFailed, unavailable
    }

    func expired(_ policy: CatalogRetryPolicy, now: TimeInterval) -> Bool {
        guard let started else { return false }
        return now - started >= Double(policy.maxRecoveryDurationSeconds)
    }

    mutating func next(current: Int, eligible: [Int], policy: CatalogRetryPolicy, now: TimeInterval) -> Decision {
        guard policy.valid, current > 0 else { return .unavailable }
        if started == nil { started = now; original = current }
        if expired(policy, now: now) { return .exhausted }
        guard eligible.contains(where: { $0 > 0 }) else { return .unavailable }
        if alternatives.isEmpty && retries < policy.sameServerRetryCount && eligible.contains(current) {
            retries += 1
            return .retry(current)
        }
        guard let next = eligible.first(where: { $0 > 0 && $0 != original && !alternatives.contains($0) }) else {
            return .allFailed
        }
        guard alternatives.count < policy.maxAlternativeServers else { return .exhausted }
        alternatives.insert(next)
        return .retry(next)
    }
}
