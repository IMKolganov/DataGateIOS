//
//  VPNConnectionViewModel.swift
//  DataGateIOS
//

import Foundation
import NetworkExtension

/// ViewModel for managing VPN connections in UI
@Observable
@MainActor
final class VPNConnectionViewModel {
    private var generation = 0
    private let diagnostics = CatalogDiagnostics()
    private let openVpnService = OpenVpnService.shared
    
    var connectionStatus: NEVPNStatus = .invalid
    var isConnecting = false
    var connectionError: String?
    var statistics: VPNStatistics?
    var extensionLogs: [String] = []
    var showLogs = false
    /// Last tunnel settings applied by extension (gateway, IP, DNS) — set after connect when logs are fetched.
    var lastAppliedTunnelSettings: String?
    private var lastLogTimestamp: TimeInterval = 0 // Track last loaded log timestamp
    
    /// Start observing VPN status changes
    func startObserving() {
        Task { @MainActor in
            await updateConnectionStatus()
            
            // Periodically check status
            while true {
                try? await Task.sleep(nanoseconds: 2_000_000_000) // Check every 2 seconds
                await updateConnectionStatus()
                
                // Refresh logs periodically if they are visible (only new logs)
                if showLogs {
                    await refreshLogs() // This will only fetch new logs
                }
            }
        }
    }
    
    /// Connect to VPN server using .ovpn config (certificate-based)
    func connect(
        server: OpenVpnServerDto,
        ovpnConfigContent: String
    ) async {
        isConnecting = true
        connectionError = nil
        extensionLogs = [] // Clear logs on new connection attempt
        lastAppliedTunnelSettings = nil
        lastLogTimestamp = 0 // Reset timestamp
        
        do {
            try await openVpnService.connectToServer(
                server,
                ovpnConfigContent: ovpnConfigContent
            )
            await updateConnectionStatus()
            
            // Fetch logs after connection attempt
            await loadAllLogs()
        } catch {
            connectionError = error.localizedDescription
            
            // Fetch logs on error
            await loadAllLogs()
        }
        
        isConnecting = false
    }
    
    /// Select a supported server, issue its device profile, and start OpenVPN-over-WSS or Xray.
    func connectWithServerConfig(appState: AppState) async {
        guard !isConnecting else { return }
        isConnecting = true
        connectionError = nil
        extensionLogs = []
        lastAppliedTunnelSettings = nil
        lastLogTimestamp = 0
        
        defer { isConnecting = false }
        
        guard let token = appState.bearerToken else {
            connectionError = "Not authorized"
            return
        }
        guard let externalId = appState.externalId, !externalId.isEmpty else {
            connectionError = "ExternalId is not available (missing in token)"
            return
        }
        generation += 1
        let cycle = generation
        diagnostics.begin(automatic: true)
        let installationHash = InstallationIdManager.shared.installationHash()
        let issuedTo = "datagate ios user \(externalId) device \(installationHash)"
        print("[VPN] connectWithServerConfig: externalId=\(externalId), issuedTo=\(issuedTo)")
        
        var retry: BestServerResult?
        var permission: CatalogRetryPolicy?
        repeat {
            await runAttempt(appState: appState, token: token, externalId: externalId, issuedTo: issuedTo,
                             cycle: cycle, retry: retry, permission: permission)
            guard cycle == generation, !Task.isCancelled, let policy = await diagnostics.retryPolicy(),
                  await openVpnService.getConnectionStatus() == .connecting, cycle == generation else { return }
            let rows: [BestServerResult]? = await withCheckedContinuation { continuation in
                openVpnService.getAllServersWithStatus(authToken: token, appState: appState) { result in
                    let candidates = try? result.get().openVpnServerWithStatuses.compactMap { BestServerResult.from($0) }
                    continuation.resume(returning: candidates)
                }
            }
            guard cycle == generation else { return }
            guard let rows else {
                diagnostics.finish("ServerSelectionFailed", "ServerListUnavailable")
                return
            }
            guard await diagnostics.retryPolicy() == policy, cycle == generation,
                  await openVpnService.getConnectionStatus() == .connecting, cycle == generation else { return }
            let ranked = rows.sorted { $0.countConnectedClients < $1.countConnectedClients }
            guard let target = diagnostics.retryTarget(policy, eligible: ranked.map(\.serverId)),
                  let candidate = ranked.first(where: { $0.serverId == target }) else { return }
            let stopped = await VPNManager.shared.stopPendingAttempt { self.generation == cycle }
            guard cycle == generation else { return }
            guard stopped, await diagnostics.eligibleToRestart(policy), cycle == generation else {
                if cycle == generation { diagnostics.finish("ConnectionFailed", "VpnHandshakeTimeout") }
                return
            }
            retry = candidate
            permission = policy
            connectionError = nil
        } while cycle == generation && !Task.isCancelled
    }

    private func runAttempt(appState: AppState, token: String, externalId: String, issuedTo: String,
                            cycle: Int, retry: BestServerResult?, permission: CatalogRetryPolicy?) async {
        await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
            let selected: (Result<BestServerResult, Error>) -> Void = { [weak self] result in
                Task { @MainActor in
                    guard self?.generation == cycle else { continuation.resume(); return }
                    switch result {
                    case .success(let best):
                        self?.diagnostics.selected(best.serverId, xray: best.serverType == .xray)
                        print("[VPN] getBest OK: serverId=\(best.serverId), name=\(best.name ?? "?")")
                        let commonName = InstallationIdManager.shared.fullInstallationId(serverId: best.serverId, googleUserId: externalId)
                        print("[VPN] ensureAndDownloadDeviceFile: vpnServerId=\(best.serverId), commonName=\(commonName)")
                        OpenVpnService.shared.ensureAndDownloadDeviceFile(
                            vpnServerId: best.serverId,
                            serverType: best.serverType,
                            commonName: commonName,
                            externalId: externalId,
                            issuedTo: issuedTo,
                            authToken: token,
                            appState: appState
                        ) { [weak self] fileResult in
                            Task { @MainActor in
                                guard self?.generation == cycle else { continuation.resume(); return }
                                if let permission {
                                    guard await self?.diagnostics.eligibleToRestart(permission) == true,
                                          await OpenVpnService.shared.getConnectionStatus() == .disconnected,
                                          self?.generation == cycle else {
                                        if self?.generation == cycle { self?.diagnostics.finish("RecoveryBudgetExhausted", "RecoveryBudgetExhausted") }
                                        continuation.resume()
                                        return
                                    }
                                }
                                switch fileResult {
                                case .success(let downloaded):
                                    print("[VPN] ensureAndDownloadDeviceFile OK: fileName=\(downloaded.fileName), content size=\(downloaded.content.count) bytes")
                                    do {
                                        try await OpenVpnService.shared.connectWithDownloadedConfig(best: best, ovpnContent: downloaded.content)
                                        await self?.updateConnectionStatus()
                                        await self?.loadAllLogs()
                                        print("[VPN] connectWithDownloadedConfig completed without throw")
                                        // Keep showing "Connecting..." until tunnel reaches a terminal state or timeout
                                        let policy = await self?.diagnostics.retryPolicy()
                                        let timeoutSeconds = ((policy?.vpnHandshakeTimeoutMs ?? 15000) + 999) / 1000
                                        for i in 0..<timeoutSeconds {
                                            try? await Task.sleep(nanoseconds: 1_000_000_000)
                                            guard self?.generation == cycle else { continuation.resume(); return }
                                            await self?.updateConnectionStatus()
                                            if i % 2 == 1 { await self?.refreshLogs() }
                                            let status = await OpenVpnService.shared.getConnectionStatus()
                                            if status == .connected {
                                                self?.diagnostics.observe(status)
                                                print("[VPN] Tunnel connected")
                                                break
                                            }
                                            if status == .disconnected || status == .invalid {
                                                print("[VPN] Tunnel did not connect: status=\(status.rawValue)")
                                                self?.diagnostics.finish("ConnectionFailed", "Unknown")
                                                if status == .disconnected {
                                                    self?.connectionError = "Connection failed or was disconnected"
                                                }
                                                break
                                            }
                                        }
                                        // If we exited the loop without connecting, show timeout or extension error
                                        if await OpenVpnService.shared.getConnectionStatus() != .connected {
                                            let live = await self?.diagnostics.retryPolicy()
                                            if policy == nil || live != policy {
                                                self?.diagnostics.finish("ConnectionFailed", "VpnHandshakeTimeout")
                                            }
                                            let extError = await self?.getExtensionError()
                                            self?.connectionError = extError ?? "Connection timed out. Try again or check extension logs."
                                            if extError != nil { await self?.loadAllLogs() }
                                        }
                                    } catch {
                                        self?.diagnostics.finish("ConnectionFailed", "Unknown")
                                        print("[VPN] connectWithDownloadedConfig error: \(error)")
                                        self?.connectionError = error.localizedDescription
                                        await self?.loadAllLogs()
                                    }
                                case .failure(let error):
                                    self?.diagnostics.finish("ConfigurationFailed", "ConfigurationDownloadFailed")
                                    print("[VPN] ensureAndDownloadDeviceFile failed: \(error)")
                                    self?.connectionError = error.localizedDescription
                                }
                                continuation.resume()
                            }
                        }
                    case .failure(let error):
                        self?.diagnostics.finish("ServerSelectionFailed", "ServerListUnavailable")
                        print("[VPN] getBest failed: \(error)")
                        self?.connectionError = error.localizedDescription
                        continuation.resume()
                    }
                }
            }
            if let retry { selected(.success(retry)) }
            else { OpenVpnService.shared.getBest(authToken: token, appState: appState, completion: selected) }
        }
    }
    
    /// Get error from Extension via app message
    private func getExtensionError() async -> String? {
        return await openVpnService.getExtensionError()
    }
    
    /// Disconnect from VPN
    func disconnect() async {
        do {
            generation += 1
            diagnostics.cancel()
            try await openVpnService.disconnect()
            await updateConnectionStatus()
        } catch {
            connectionError = error.localizedDescription
        }
    }
    
    /// Update connection status
    func updateConnectionStatus() async {
        connectionStatus = await openVpnService.getConnectionStatus()
        diagnostics.observe(connectionStatus)
    }
    
    /// Update statistics
    func updateStatistics() async {
        statistics = await openVpnService.getStatistics()
    }
    
    /// Start periodic statistics updates
    func startStatisticsUpdates() {
        Task {
            while true {
                await updateStatistics()
                try? await Task.sleep(nanoseconds: 5_000_000_000) // 5 seconds
            }
        }
    }
    
    /// Get status description
    var statusDescription: String {
        switch connectionStatus {
        case .invalid:
            return "Invalid"
        case .disconnected:
            return "Disconnected"
        case .connecting:
            return "Connecting..."
        case .connected:
            return "Connected"
        case .reasserting:
            return "Reconnecting..."
        case .disconnecting:
            return "Disconnecting..."
        @unknown default:
            return "Unknown"
        }
    }
    
    /// Check if VPN is connected
    var isConnected: Bool {
        connectionStatus == .connected
    }
    
    /// Refresh Extension logs (only new ones)
    func refreshLogs() async {
        let (newLogs, maxTimestamp, lastSettings) = await openVpnService.getExtensionLogs(since: lastLogTimestamp)
        if let settings = lastSettings, !settings.isEmpty {
            lastAppliedTunnelSettings = "Gateway: \(settings["tunnelRemote"] ?? "?"), IP: \(settings["IPv4"] ?? "?"), DNS: \(settings["dns"] ?? "?")"
        }
        if let logs = newLogs, !logs.isEmpty {
            extensionLogs.append(contentsOf: logs)
            lastLogTimestamp = maxTimestamp
            if extensionLogs.count > 100 {
                extensionLogs.removeFirst(extensionLogs.count - 100)
            }
        }
    }
    
    
    /// Load all logs (reset and load everything)
    func loadAllLogs() async {
        lastLogTimestamp = 0 // Reset timestamp to load all
        let (logs, maxTimestamp, lastSettings) = await openVpnService.getExtensionLogs(since: 0)
        
        if let settings = lastSettings, !settings.isEmpty {
            lastAppliedTunnelSettings = "Gateway: \(settings["tunnelRemote"] ?? "?"), IP: \(settings["IPv4"] ?? "?"), DNS: \(settings["dns"] ?? "?")"
        } else {
            lastAppliedTunnelSettings = nil
        }
        if let logEntries = logs, !logEntries.isEmpty {
            extensionLogs = Array(logEntries.suffix(100))
            lastLogTimestamp = maxTimestamp
        } else {
            extensionLogs = []
        }
    }
    
    /// Toggle logs visibility
    func toggleLogs() {
        showLogs.toggle()
    }
}
