#if canImport(Testing)
import Testing
@testable import RelayBoxApp
import Foundation

struct ShareLinkParserTests {
    @Test func parsesShadowsocksSIP002Base64() throws {
        let userInfo = Data("aes-256-gcm:test-password".utf8).base64EncodedString()
        let url = "ss://\(userInfo)@198.51.100.1:8388?plugin=obfs-local%3Bobfs%3Dhttp#Test%20SS"
        let server = try #require(ShareLinkParser.parse(url))

        #expect(server.type == .shadowsocks)
        #expect(server.host == "198.51.100.1")
        #expect(server.port == 8388)
        #expect(server.method == "aes-256-gcm")
        #expect(server.password == "test-password")
        #expect(server.plugin == "obfs-local")
        #expect(server.pluginOpts == "obfs=http")
        #expect(server.name == "Test SS")
    }

    @Test func parsesShadowsocksSIP002CleartextAndIPv6() throws {
        let url = "ss://chacha20-ietf-poly1305:test-pass@[2001:db8::1]:443#IPv6Node"
        let server = try #require(ShareLinkParser.parse(url))

        #expect(server.type == .shadowsocks)
        #expect(server.host == "2001:db8::1")
        #expect(server.port == 443)
        #expect(server.method == "chacha20-ietf-poly1305")
        #expect(server.password == "test-pass")
        #expect(server.name == "IPv6Node")
    }

    @Test func parsesShadowsocksLegacyBase64() throws {
        let payload = Data("aes-128-gcm:test-secret@203.0.113.10:9000".utf8).base64EncodedString()
        let server = try #require(ShareLinkParser.parse("ss://\(payload)#Legacy"))

        #expect(server.type == .shadowsocks)
        #expect(server.host == "203.0.113.10")
        #expect(server.port == 9000)
        #expect(server.method == "aes-128-gcm")
        #expect(server.password == "test-secret")
        #expect(server.name == "Legacy")
    }

    @Test func parsesVLESSTLSWebSocket() throws {
        let url = "vless://00000000-0000-4000-8000-000000000001@example.com:443?security=tls&sni=cdn.example.com&fp=chrome&alpn=h2,http/1.1&type=ws&path=/ws&host=ws.example.com&allowInsecure=1#VLESS%20WS"
        let server = try #require(ShareLinkParser.parse(url))

        #expect(server.type == .vless)
        #expect(server.host == "example.com")
        #expect(server.port == 443)
        #expect(server.uuid == "00000000-0000-4000-8000-000000000001")
        #expect(server.enableTLS)
        #expect(server.allowInsecure)
        #expect(server.serverName == "cdn.example.com")
        #expect(server.tlsFingerprint == "chrome")
        #expect(server.alpn == ["h2", "http/1.1"])
        #expect(server.transportType == "ws")
        #expect(server.transportPath == "/ws")
        #expect(server.transportHost == "ws.example.com")
        #expect(server.name == "VLESS WS")
    }

    @Test func parsesVLESSRealityGRPC() throws {
        let url = "vless://00000000-0000-4000-8000-000000000002@198.51.100.2:443?security=reality&sni=www.example.com&fp=safari&pbk=dummy-public-key&sid=abcd1234&flow=xtls-rprx-vision&type=grpc&serviceName=test-grpc#RealityNode"
        let server = try #require(ShareLinkParser.parse(url))

        #expect(server.type == .vless)
        #expect(server.enableTLS)
        #expect(server.realityPublicKey == "dummy-public-key")
        #expect(server.realityShortId == "abcd1234")
        #expect(server.flow == "xtls-rprx-vision")
        #expect(server.transportType == "grpc")
        #expect(server.grpcServiceName == "test-grpc")
    }

    @Test func parsesVMessStringAndIntPorts() throws {
        let dictString: [String: Any] = [
            "ps": "VMess-Str",
            "add": "example.com",
            "port": "443",
            "id": "00000000-0000-4000-8000-000000000003",
            "aid": "0",
            "scy": "auto",
            "net": "ws",
            "host": "edge.example.com",
            "path": "/vmess",
            "tls": "tls",
            "sni": "sni.example.com"
        ]
        let dictInt: [String: Any] = [
            "ps": "VMess-Int",
            "add": "198.51.100.5",
            "port": 8443,
            "id": "00000000-0000-4000-8000-000000000004",
            "aid": 2,
            "net": "tcp",
            "tls": ""
        ]

        let encoded1 = try JSONSerialization.data(withJSONObject: dictString).base64EncodedString()
        let encoded2 = try JSONSerialization.data(withJSONObject: dictInt).base64EncodedString()

        let s1 = try #require(ShareLinkParser.parse("vmess://\(encoded1)"))
        #expect(s1.type == .vmess)
        #expect(s1.port == 443)
        #expect(s1.enableTLS)
        #expect(s1.transportType == "ws")
        #expect(s1.transportHost == "edge.example.com")
        #expect(s1.transportPath == "/vmess")
        #expect(s1.serverName == "sni.example.com")

        let s2 = try #require(ShareLinkParser.parse("vmess://\(encoded2)"))
        #expect(s2.type == .vmess)
        #expect(s2.port == 8443)
        #expect(s2.alterId == 2)
        #expect(!s2.enableTLS)
        #expect(s2.transportType == nil)
    }

    @Test func parsesTrojanAndHysteria2() throws {
        let trojan = try #require(ShareLinkParser.parse(
            "trojan://test-password@example.com:443?sni=trojan.example.com&allowInsecure=1&type=ws&path=/tj#Trojan1"
        ))
        #expect(trojan.type == .trojan)
        #expect(trojan.enableTLS)
        #expect(trojan.allowInsecure)
        #expect(trojan.password == "test-password")
        #expect(trojan.serverName == "trojan.example.com")
        #expect(trojan.transportType == "ws")
        #expect(trojan.transportPath == "/tj")

        let hy2 = try #require(ShareLinkParser.parse(
            "hy2://test-hy2-pass@203.0.113.2:8443?sni=hy2.example.com&insecure=1&obfs=salamander&obfs-password=obfs-pass&alpn=h3#Hy2Node"
        ))
        #expect(hy2.type == .hysteria2)
        #expect(hy2.enableTLS)
        #expect(hy2.allowInsecure)
        #expect(hy2.password == "test-hy2-pass")
        #expect(hy2.obfsType == "salamander")
        #expect(hy2.obfsPassword == "obfs-pass")
        #expect(hy2.alpn == ["h3"])
    }

    @Test func parsesBatchAndBase64SubscriptionPayload() {
        let raw = """
        ss://aes-256-gcm:test-pass@198.51.100.1:8388#Node1
        trojan://test-pass@example.com:443?sni=example.com#Node2
        not-a-valid-line
        """
        let rawServers = ShareLinkParser.parseBatch(raw)
        #expect(rawServers.count == 2)
        #expect(rawServers[0].name == "Node1")
        #expect(rawServers[1].name == "Node2")

        let base64Body = Data(raw.utf8).base64EncodedString()
        let decodedServers = ShareLinkParser.parseBatch(base64Body)
        #expect(decodedServers.count == 2)
        #expect(decodedServers[0].type == .shadowsocks)
        #expect(decodedServers[1].type == .trojan)
    }

    @Test func parsesSubscriptionUserInfoHeader() {
        let header = "upload=1024; download=2048; total=1048576; expire=1800000000"
        let info = ShareLinkParser.parseSubscriptionUserInfo(header)

        #expect(info.upload == 1024)
        #expect(info.download == 2048)
        #expect(info.total == 1048576)
        #expect(info.expireAt == Date(timeIntervalSince1970: 1800000000))
    }

    @Test func rejectsMalformedShareLinks() {
        #expect(ShareLinkParser.parse("") == nil)
        #expect(ShareLinkParser.parse("invalid://example.com") == nil)
        #expect(ShareLinkParser.parse("ss://not-valid-base64") == nil)
        #expect(ShareLinkParser.parse("vless://missing-port@example.com") == nil)
        #expect(ShareLinkParser.parse("vmess://not-json") == nil)
        #expect(ShareLinkParser.parse("trojan://example.com:443") == nil)
    }
}
#endif
