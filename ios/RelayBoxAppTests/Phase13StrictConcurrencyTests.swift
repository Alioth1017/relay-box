#if canImport(Testing)
import Foundation
import Testing
@testable import RelayBoxApp

struct Phase13StrictConcurrencyTests {
    @Test func appGroupStorageAndAppConfigSafeAccess() throws {
        #expect(AppConfig.vpnMtu > 0)
        #expect(AppConfig.appGroupId.hasPrefix("group."))
        #expect(!AppConfig.appGroupId.contains("$("))
        #expect(AppConfig.appGroupId == WidgetStateStore.appGroupId)

        let secretURL = try #require(
            URL(string: "https://sub.example.com/api/v1/subscribe?token=super-secret&flag=1#frag")
        )
        let redacted = AppGroupStorage.redactedHost(for: secretURL)
        #expect(redacted == "sub.example.com")
        #expect(!redacted.contains("super-secret"))
        #expect(!redacted.contains("/api/v1/subscribe"))
        #expect(!redacted.contains("flag=1"))

        let hostlessFileURL = try #require(URL(string: "file:///var/mobile/secret-token.json"))
        #expect(AppGroupStorage.redactedHost(for: hostlessFileURL) == "<redacted>")

        let relativeURL = try #require(URL(string: "/path/with?token=secret"))
        #expect(AppGroupStorage.redactedHost(for: relativeURL) == "<redacted>")
    }
}
#endif
