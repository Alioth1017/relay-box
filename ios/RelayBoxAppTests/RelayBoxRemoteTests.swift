import Foundation
import Testing
@testable import RelayBoxApp

private final class MockRelayBoxURLProtocol: URLProtocol, @unchecked Sendable {
    nonisolated(unsafe) static var handler: ((URLRequest) throws -> (HTTPURLResponse, Data))?

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    override func startLoading() {
        guard let handler = Self.handler else {
            client?.urlProtocol(self, didFailWithError: URLError(.badServerResponse))
            return
        }
        do {
            let (response, data) = try handler(request)
            client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
            client?.urlProtocol(self, didLoad: data)
            client?.urlProtocolDidFinishLoading(self)
        } catch {
            client?.urlProtocol(self, didFailWithError: error)
        }
    }

    override func stopLoading() {}
}

@Suite(.serialized) struct RelayBoxRemoteTests {
    private func loadFixtureDER(named filename: String) throws -> Data {
        let sourceURL = URL(fileURLWithPath: #filePath)
        let fixtureURL = sourceURL
            .deletingLastPathComponent()
            .appendingPathComponent("Fixtures")
            .appendingPathComponent(filename)
        return try Data(contentsOf: fixtureURL)
    }

    @Test func asn1SPKIMatchesOpenSSLForECAndRSACertificates() throws {
        let ecDER = try loadFixtureDER(named: "test_ec_cert.der")
        let ecHash = try RelayBoxASN1SPKI.extractSPKISHA256(fromCertificateDER: ecDER)
        #expect(ecHash == "4d1a5d32694d04b188457f69bd31306dc69d864f1e25e8c32e9b6b84c72e307e")

        let rsaDER = try loadFixtureDER(named: "test_rsa_cert.der")
        let rsaHash = try RelayBoxASN1SPKI.extractSPKISHA256(fromCertificateDER: rsaDER)
        #expect(rsaHash == "dc6e8a08d9bf39c36cc63cd0da8c9ef75810e47a436e6ee8fe039b059920efce")

        #expect(RelayBoxASN1SPKI.constantTimeEquals(ecHash, ecHash.uppercased()))
        #expect(!RelayBoxASN1SPKI.constantTimeEquals(ecHash, rsaHash))
        #expect(!RelayBoxASN1SPKI.constantTimeEquals("not-hex", ecHash))

        // Reject malformed / indefinite-length / truncated DER
        #expect(throws: RelayBoxSPKIError.self) {
            try RelayBoxASN1SPKI.extractSPKISHA256(fromCertificateDER: Data())
        }
        #expect(throws: RelayBoxSPKIError.self) {
            try RelayBoxASN1SPKI.extractSPKISHA256(fromCertificateDER: Data([0x30, 0x80, 0x00, 0x00]))
        }
        #expect(throws: RelayBoxSPKIError.self) {
            try RelayBoxASN1SPKI.extractSPKISHA256(fromCertificateDER: Data(ecDER.prefix(20)))
        }
    }

    @Test func remoteNodeStoreIsolatesPasswordsInSecretStore() throws {
        let tmpDir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmpDir) }

        let fileURL = tmpDir.appendingPathComponent("remote_nodes.json")
        let secretStore = InMemorySecretStore()
        let store = RelayBoxRemoteNodeStore(fileURL: fileURL, secretStore: secretStore)

        let url = try #require(URL(string: "https://node.example.test:20890"))
        let node = RelayBoxRemoteNode(
            name: "Home Gateway",
            baseURL: url,
            pinnedSPKISHA256: "4d1a5d32694d04b188457f69bd31306dc69d864f1e25e8c32e9b6b84c72e307e"
        )
        store.upsert(node)
        store.savePassword("super-secret-admin-pw", for: node.id)

        let rawJSON = try String(contentsOf: fileURL, encoding: .utf8)
        #expect(!rawJSON.contains("super-secret-admin-pw"))
        #expect(rawJSON.contains("Home Gateway"))
        #expect(store.readPassword(for: node.id) == "super-secret-admin-pw")

        store.remove(id: node.id)
        #expect(store.nodes.isEmpty)
        #expect(store.readPassword(for: node.id) == nil)
    }

    @Test func remoteClientLogin2FASyncDoctorExportAnd401Eviction() async throws {
        let baseURL = try #require(URL(string: "https://mock.relay.test:20890"))
        let node = RelayBoxRemoteNode(name: "Mock VPS", baseURL: baseURL)
        let client = RelayBoxRemoteClient(protocolClasses: [MockRelayBoxURLProtocol.self])
        defer { MockRelayBoxURLProtocol.handler = nil }

        // 1. totp_required challenge
        MockRelayBoxURLProtocol.handler = { req in
            let resp = HTTPURLResponse(url: req.url!, statusCode: 200, httpVersion: nil, headerFields: nil)!
            return (resp, Data(#"{"authenticated":false,"totp_required":true}"#.utf8))
        }
        await #expect(throws: RelayBoxRemoteError.totpRequired) {
            try await client.login(node: node, password: "pw")
        }

        // 2. Successful login + status + version + sync + doctor + export
        MockRelayBoxURLProtocol.handler = { req in
            let path = req.url?.path ?? ""
            switch path {
            case "/api/login":
                let headers = ["Set-Cookie": "relay_session=sess123; HttpOnly; SameSite=Strict"]
                let resp = HTTPURLResponse(url: req.url!, statusCode: 200, httpVersion: nil, headerFields: headers)!
                return (resp, Data(#"{"authenticated":true,"csrf_token":"csrf456"}"#.utf8))
            case "/api/status":
                let resp = HTTPURLResponse(url: req.url!, statusCode: 200, httpVersion: nil, headerFields: nil)!
                return (resp, Data(#"{"sing_box_pid":4321,"enabled_region_count":3,"cert":{"not_after":"2027-06-01"}}"#.utf8))
            case "/api/version":
                let resp = HTTPURLResponse(url: req.url!, statusCode: 200, httpVersion: nil, headerFields: nil)!
                return (resp, Data(#"{"current_version":"3.0.0"}"#.utf8))
            case "/api/sync":
                #expect(req.value(forHTTPHeaderField: "X-CSRF-Token") == "csrf456")
                #expect(req.value(forHTTPHeaderField: "Cookie") == "relay_session=sess123")
                let resp = HTTPURLResponse(url: req.url!, statusCode: 200, httpVersion: nil, headerFields: nil)!
                return (resp, Data(#"{"ok":true}"#.utf8))
            case "/api/doctor":
                #expect(req.value(forHTTPHeaderField: "X-CSRF-Token") == "csrf456")
                let resp = HTTPURLResponse(url: req.url!, statusCode: 200, httpVersion: nil, headerFields: nil)!
                return (resp, Data(#"{"passed":true,"checks":[{"step":1,"name":"config","status":"ok","detail":"valid"}]}"#.utf8))
            case "/api/export":
                let resp = HTTPURLResponse(url: req.url!, statusCode: 200, httpVersion: nil, headerFields: nil)!
                return (resp, Data(#"{"public_sub_urls":{"singbox":"https://mock.relay.test:20880/sub/tok?format=singbox"},"subscriptions":[{"is_default":true,"portal_url":"https://mock.relay.test:20880/portal/tok"}]}"#.utf8))
            default:
                let resp = HTTPURLResponse(url: req.url!, statusCode: 404, httpVersion: nil, headerFields: nil)!
                return (resp, Data())
            }
        }

        let status = try await client.login(node: node, password: "pw", totpCode: "123456")
        #expect(status.running == true)
        #expect(status.regionsCount == 3)
        #expect(status.version == "3.0.0")
        #expect(status.certExpires == "2027-06-01")
        #expect(await client.isUnlocked(nodeID: node.id) == true)

        try await client.triggerSync(node: node)

        let report = try await client.runDoctor(node: node)
        #expect(report.passed == true)
        #expect(report.checks.count == 1)

        let export = try await client.fetchExportBundle(node: node)
        #expect(export.singBoxSubURL.absoluteString == "https://mock.relay.test:20880/sub/tok?format=singbox")
        #expect(export.portalURL?.absoluteString == "https://mock.relay.test:20880/portal/tok")

        // 3. Redirect blocked
        MockRelayBoxURLProtocol.handler = { req in
            let resp = HTTPURLResponse(url: req.url!, statusCode: 302, httpVersion: nil, headerFields: ["Location": "https://evil.test"])!
            return (resp, Data())
        }
        await #expect(throws: RelayBoxRemoteError.redirectBlocked) {
            try await client.triggerSync(node: node)
        }

        // 4. 401 evicts session
        MockRelayBoxURLProtocol.handler = { req in
            let resp = HTTPURLResponse(url: req.url!, statusCode: 401, httpVersion: nil, headerFields: nil)!
            return (resp, Data())
        }
        await #expect(throws: RelayBoxRemoteError.sessionExpired) {
            try await client.refreshStatus(node: node)
        }
        #expect(await client.isUnlocked(nodeID: node.id) == false)
    }

    @Test func pairDeepLinkValidationRejectsUnsafePayloads() throws {
        let validSPKI = "4d1a5d32694d04b188457f69bd31306dc69d864f1e25e8c32e9b6b84c72e307e"
        let validURL = try #require(URL(string: "relaybox://pair?url=https%3A%2F%2Frelay.example.test%3A20890&name=Home&spki=\(validSPKI)"))
        if case .pairRemoteNode(let payload) = DeepLinkParser.parse(validURL) {
            #expect(payload.name == "Home")
            #expect(payload.spkiSHA256 == validSPKI)
            #expect(payload.url.host == "relay.example.test")
        } else {
            Issue.record("Expected pairRemoteNode for valid relaybox://pair")
        }

        // Reject http://, embedded userinfo, bad SPKI, and secret query params
        let httpPair = try #require(URL(string: "relaybox://pair?url=http%3A%2F%2Frelay.example.test%3A20890"))
        #expect(DeepLinkParser.parse(httpPair) == nil)

        let credPair = try #require(URL(string: "relaybox://pair?url=https%3A%2F%2Fadmin%3Apw%40relay.example.test%3A20890"))
        #expect(DeepLinkParser.parse(credPair) == nil)

        let badSPKI = try #require(URL(string: "relaybox://pair?url=https%3A%2F%2Frelay.example.test%3A20890&spki=abcd"))
        #expect(DeepLinkParser.parse(badSPKI) == nil)

        let secretPair = try #require(URL(string: "relaybox://pair?url=https%3A%2F%2Frelay.example.test%3A20890&password=leaked"))
        #expect(DeepLinkParser.parse(secretPair) == nil)

        let tokenPair = try #require(URL(string: "relaybox://pair?url=https%3A%2F%2Frelay.example.test%3A20890&token=leaked"))
        #expect(DeepLinkParser.parse(tokenPair) == nil)

        let importLink = try #require(URL(string: "relaybox://import?url=https%3A%2F%2Frelay.example.test%3A20880%2Fsub%2Ftok"))
        if case .importSubscription(let subURL) = DeepLinkParser.parse(importLink) {
            #expect(subURL.host == "relay.example.test")
        } else {
            Issue.record("Expected importSubscription for relaybox://import")
        }

        let openLink = try #require(URL(string: "relaybox://open"))
        #expect(DeepLinkParser.parse(openLink) == nil)
    }
}
