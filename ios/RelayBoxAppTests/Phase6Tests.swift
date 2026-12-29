#if canImport(Testing)
import Testing
@testable import RelayBoxApp
import Foundation
import Libbox

struct Phase6Tests {
    @Test func mapsSTUNNATCodesToLocalizationKeys() {
        #expect(TunnelCommandService.natMappingLocalizationKey(for: LibboxNATMappingEndpointIndependent) == "nat_endpoint_independent")
        #expect(TunnelCommandService.natMappingLocalizationKey(for: LibboxNATMappingAddressDependent) == "nat_address_dependent")
        #expect(TunnelCommandService.natMappingLocalizationKey(for: LibboxNATMappingAddressAndPortDependent) == "nat_address_port_dependent")
        #expect(TunnelCommandService.natMappingLocalizationKey(for: -1) == "nat_unknown")

        #expect(TunnelCommandService.natFilteringLocalizationKey(for: LibboxNATFilteringEndpointIndependent) == "nat_endpoint_independent")
        #expect(TunnelCommandService.natFilteringLocalizationKey(for: LibboxNATFilteringAddressDependent) == "nat_address_dependent")
        #expect(TunnelCommandService.natFilteringLocalizationKey(for: LibboxNATFilteringAddressAndPortDependent) == "nat_address_port_dependent")
        #expect(TunnelCommandService.natFilteringLocalizationKey(for: -1) == "nat_unknown")
    }

    @Test func routingModeAppEnumRoundTrips() {
        for mode in [RoutingMode.config, .proxy, .direct] {
            let appEnum = RoutingModeAppEnum(routingMode: mode)
            #expect(appEnum.routingMode == mode)
        }
    }

    @Test func allLocalizationsMatchEnglishKeysInAppBundle() throws {
        let appBundle = Bundle.main
        func loadStrings(_ lang: String) throws -> [String: String] {
            let url = try #require(appBundle.url(forResource: "Localizable", withExtension: "strings", subdirectory: "\(lang).lproj")
                ?? appBundle.path(forResource: lang, ofType: "lproj").flatMap { URL(fileURLWithPath: $0).appendingPathComponent("Localizable.strings") })
            let dict = try #require(NSDictionary(contentsOf: url) as? [String: String])
            return dict
        }

        let english = try loadStrings("en")
        #expect(!english.isEmpty)
        let enKeys = Set(english.keys)

        for lang in ["zh-Hans", "zh-Hant", "ja", "ko", "es", "ru"] {
            let localized = try loadStrings(lang)
            let missing = enKeys.subtracting(localized.keys).sorted()
            #expect(missing.isEmpty, "Language \(lang) missing keys: \(missing)")
        }
    }
}
#endif
