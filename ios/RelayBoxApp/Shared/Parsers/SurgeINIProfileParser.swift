import Foundation

extension ProfileImportParser {

    // MARK: - Surge / RelayBox .conf

    static func looksLikeSurgeConfig(_ content: String) -> Bool {
        content.components(separatedBy: .newlines).contains {
            $0.trimmingCharacters(in: .whitespaces) == "[Rule]"
        }
    }

    public static func parseSurgeRules(_ content: String) -> [Rule] {
        var currentSection = ""
        var parsedRules: [Rule] = []

        for line in content.components(separatedBy: .newlines) {
            guard parsedRules.count < maxRules else { break }
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            if trimmed.isEmpty || trimmed.hasPrefix("#") || trimmed.hasPrefix("//") { continue }

            if trimmed.hasPrefix("[") && trimmed.hasSuffix("]") {
                currentSection = trimmed
                continue
            }

            if currentSection == "[Rule]" {
                let parts = trimmed.components(separatedBy: ",")
                    .map { $0.trimmingCharacters(in: .whitespaces) }
                guard parts.count >= 2,
                      let type = RuleType(rawValue: parts[0].uppercased()) else {
                    continue
                }
                if type == .match || type == .final {
                    let policyStr = (parts.count >= 3 ? parts[2] : parts[1]).uppercased()
                    if let policy = RulePolicy(rawValue: policyStr) {
                        parsedRules.append(Rule(type: type, value: "", policy: policy))
                    }
                } else if parts.count >= 3,
                          let policy = RulePolicy(rawValue: parts[2].uppercased()) {
                    parsedRules.append(Rule(type: type, value: parts[1], policy: policy))
                }
            }
        }
        return parsedRules
    }
}
