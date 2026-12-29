import Foundation
import Combine

/// Main-App-only store for paired remote `relay-box` gateways.
/// Security invariant: metadata JSON contains NO passwords, cookies, CSRF tokens, or TOTP codes.
/// Admin passwords live exclusively in Keychain via `SecretStoring`.
public final class RelayBoxRemoteNodeStore: ObservableObject, @unchecked Sendable {
    public static let shared = RelayBoxRemoteNodeStore()
    public static let fileName = "remote_nodes.json"
    private static let passwordAccountPrefix = "remote_node_pwd."

    @Published public private(set) var nodes: [RelayBoxRemoteNode] = []

    private let fileURL: URL
    private let secretStore: SecretStoring

    public init(
        fileURL: URL = AppGroupStorage.containerDir.appendingPathComponent(fileName),
        secretStore: SecretStoring = KeychainSecretStore()
    ) {
        self.fileURL = fileURL
        self.secretStore = secretStore
        self.nodes = Self.loadNodes(from: fileURL)
    }

    private static func loadNodes(from url: URL) -> [RelayBoxRemoteNode] {
        guard let data = AppGroupStorage.coordinateRead(url: url),
              let decoded = try? JSONDecoder().decode([RelayBoxRemoteNode].self, from: data) else {
            return []
        }
        return decoded
    }

    private func persist() {
        do {
            let encoder = JSONEncoder()
            encoder.outputFormatting = [.sortedKeys]
            let data = try encoder.encode(nodes)
            AppGroupStorage.coordinateWrite(url: fileURL, data: data)
        } catch {
            RBLogger.config.error("Failed to save remote nodes: \(error.localizedDescription)")
        }
    }

    public func upsert(_ node: RelayBoxRemoteNode) {
        if let idx = nodes.firstIndex(where: { $0.id == node.id }) {
            nodes[idx] = node
        } else {
            nodes.append(node)
        }
        persist()
    }

    public func remove(id: UUID) {
        nodes.removeAll { $0.id == id }
        deletePassword(for: id)
        persist()
    }

    public func updateStatus(_ status: RelayBoxRemoteNodeStatus, for id: UUID) {
        guard let idx = nodes.firstIndex(where: { $0.id == id }) else { return }
        nodes[idx].lastStatus = status
        persist()
    }

    public func markSynced(for id: UUID, linkedSubscriptionId: UUID? = nil, portalURL: URL? = nil, at date: Date = Date()) {
        guard let idx = nodes.firstIndex(where: { $0.id == id }) else { return }
        nodes[idx].lastSyncedAt = date
        if let linkedSubscriptionId {
            nodes[idx].linkedSubscriptionId = linkedSubscriptionId
        }
        if let portalURL {
            nodes[idx].portalURL = portalURL
        }
        persist()
    }

    public func readPassword(for id: UUID) -> String? {
        secretStore.readSecret(account: Self.passwordAccountPrefix + id.uuidString)
    }

    @discardableResult
    public func savePassword(_ password: String, for id: UUID) -> Bool {
        secretStore.writeSecret(password, account: Self.passwordAccountPrefix + id.uuidString)
    }

    public func deletePassword(for id: UUID) {
        secretStore.deleteSecret(account: Self.passwordAccountPrefix + id.uuidString)
    }

    public func hasSavedPassword(for id: UUID) -> Bool {
        guard let value = readPassword(for: id) else { return false }
        return !value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    }
}
