#if canImport(Testing)
import Testing
@testable import RelayBoxApp
import Foundation

struct RelayBoxAppTests {
    @Test func ruleModelRoundTripsCodable() throws {
        let rule = Rule(type: .domainSuffix, value: "example.com", policy: .proxy, noResolve: true)
        let data = try JSONEncoder().encode(rule)
        let decoded = try JSONDecoder().decode(Rule.self, from: data)
        #expect(decoded == rule)
    }

    @Test func editableRuleTypesExcludeUnsupportedAndDuplicateTypes() {
        #expect(RuleType.editableCases == [.domain, .domainSuffix, .domainKeyword, .ipCIDR, .ipCIDR6, .match])
        #expect(!RuleType.editableCases.contains(.userAgent))
        #expect(!RuleType.editableCases.contains(.geoIP))
        #expect(!RuleType.editableCases.contains(.final))
    }

    @Test func singBoxIPAddressValidatorRecognizesIPv4AndIPv6() {
        #expect(SingBoxConfigBuilder.isIPAddress("223.5.5.5"))
        #expect(SingBoxConfigBuilder.isIPAddress("2001:4860:4860::8888"))
        #expect(!SingBoxConfigBuilder.isIPAddress("dns.google"))
        #expect(!SingBoxConfigBuilder.isIPAddress(""))
    }

    @Test func defaultAppSettingsAreSecureAndModern() {
        let defaults = AppSettingsSnapshot()
        #expect(!defaults.allowLAN)
        #expect(defaults.udpForwarding)
        #expect(defaults.enableBuiltinRuleSets)
    }
}
#elseif canImport(XCTest)
import XCTest
@testable import RelayBoxApp
import Foundation

final class RelayBoxAppTests: XCTestCase {
    func testRuleModelRoundTripsCodable() throws {
        let rule = Rule(type: .domainSuffix, value: "example.com", policy: .proxy, noResolve: true)
        let data = try JSONEncoder().encode(rule)
        let decoded = try JSONDecoder().decode(Rule.self, from: data)
        XCTAssertEqual(decoded, rule)
    }

    func testEditableRuleTypesExcludeUnsupportedAndDuplicateTypes() {
        XCTAssertEqual(RuleType.editableCases, [.domain, .domainSuffix, .domainKeyword, .ipCIDR, .ipCIDR6, .match])
    }

    func testSingBoxIPAddressValidatorRecognizesIPv4AndIPv6() {
        XCTAssertTrue(SingBoxConfigBuilder.isIPAddress("223.5.5.5"))
        XCTAssertTrue(SingBoxConfigBuilder.isIPAddress("2001:4860:4860::8888"))
        XCTAssertFalse(SingBoxConfigBuilder.isIPAddress("dns.google"))
    }

    func testDefaultAppSettingsAreSecureAndModern() {
        let defaults = AppSettingsSnapshot()
        XCTAssertFalse(defaults.allowLAN)
        XCTAssertTrue(defaults.udpForwarding)
        XCTAssertTrue(defaults.enableBuiltinRuleSets)
    }
}
#endif
