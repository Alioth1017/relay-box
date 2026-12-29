import Foundation
import CryptoKit
import Security

public enum RelayBoxSPKIError: Error, LocalizedError, Equatable, Sendable {
    case invalidDER
    case nonCanonicalLength
    case unexpectedTag(expected: UInt8, actual: UInt8)
    case truncated
    case missingCertificate

    public var errorDescription: String? {
        switch self {
        case .invalidDER: return "Certificate DER structure is invalid"
        case .nonCanonicalLength: return "Certificate DER uses non-canonical length encoding"
        case .unexpectedTag(let expected, let actual):
            return String(format: "Unexpected ASN.1 tag: expected 0x%02X, got 0x%02X", expected, actual)
        case .truncated: return "Certificate DER is truncated"
        case .missingCertificate: return "Server did not present a TLS certificate"
        }
    }
}

/// Zero-dependency DER ASN.1 extractor computing SHA-256 of the leaf certificate's
/// raw `TBSCertificate.subjectPublicKeyInfo` TLV bytes.
/// Guaranteed byte-identical to `openssl x509 -pubkey -noout | openssl pkey -pubin -outform der | sha256sum`
/// and `desktop/src-tauri/src/remote.rs::compute_spki_sha256`.
public enum RelayBoxASN1SPKI {
    private struct TLV {
        let tag: UInt8
        let fullRange: Range<Int>
        let contentRange: Range<Int>
    }

    public static func extractSPKISHA256(fromCertificateDER data: Data) throws -> String {
        let bytes = [UInt8](data)
        guard !bytes.isEmpty else { throw RelayBoxSPKIError.invalidDER }

        // Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }
        let certSeq = try parseTLV(bytes, at: 0)
        guard certSeq.tag == 0x30 else {
            throw RelayBoxSPKIError.unexpectedTag(expected: 0x30, actual: certSeq.tag)
        }
        guard certSeq.fullRange.upperBound == bytes.count else {
            throw RelayBoxSPKIError.invalidDER
        }

        // TBSCertificate ::= SEQUENCE { [0] EXPLICIT version OPTIONAL, serialNumber, signature, issuer, validity, subject, subjectPublicKeyInfo, ... }
        let tbsSeq = try parseTLV(bytes, at: certSeq.contentRange.lowerBound, limit: certSeq.contentRange.upperBound)
        guard tbsSeq.tag == 0x30 else {
            throw RelayBoxSPKIError.unexpectedTag(expected: 0x30, actual: tbsSeq.tag)
        }

        var cursor = tbsSeq.contentRange.lowerBound
        let tbsEnd = tbsSeq.contentRange.upperBound

        // Optional [0] EXPLICIT Version
        let firstField = try parseTLV(bytes, at: cursor, limit: tbsEnd)
        if firstField.tag == 0xA0 {
            cursor = firstField.fullRange.upperBound
        }

        // serialNumber (INTEGER 0x02)
        let serial = try parseTLV(bytes, at: cursor, limit: tbsEnd)
        guard serial.tag == 0x02 else {
            throw RelayBoxSPKIError.unexpectedTag(expected: 0x02, actual: serial.tag)
        }
        cursor = serial.fullRange.upperBound

        // signature (SEQUENCE 0x30), issuer (SEQUENCE 0x30), validity (SEQUENCE 0x30), subject (SEQUENCE 0x30)
        for _ in 0..<4 {
            let field = try parseTLV(bytes, at: cursor, limit: tbsEnd)
            guard field.tag == 0x30 else {
                throw RelayBoxSPKIError.unexpectedTag(expected: 0x30, actual: field.tag)
            }
            cursor = field.fullRange.upperBound
        }

        // subjectPublicKeyInfo (SEQUENCE 0x30) — hash the FULL TLV (tag + length + value)
        let spki = try parseTLV(bytes, at: cursor, limit: tbsEnd)
        guard spki.tag == 0x30 else {
            throw RelayBoxSPKIError.unexpectedTag(expected: 0x30, actual: spki.tag)
        }

        let spkiBytes = bytes[spki.fullRange]
        let digest = SHA256.hash(data: spkiBytes)
        return digest.map { String(format: "%02x", $0) }.joined()
    }

    public static func extractSPKISHA256(from certificate: SecCertificate) throws -> String {
        let der = SecCertificateCopyData(certificate) as Data
        return try extractSPKISHA256(fromCertificateDER: der)
    }

    public static func subjectSummary(from certificate: SecCertificate) -> String {
        (SecCertificateCopySubjectSummary(certificate) as String?) ?? "Unknown Certificate"
    }

    public static func isValidSPKIHex(_ value: String) -> Bool {
        let normalized = value.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard normalized.count == 64 else { return false }
        return normalized.utf8.allSatisfy { byte in
            (byte >= 0x30 && byte <= 0x39) || (byte >= 0x61 && byte <= 0x66)
        }
    }

    public static func constantTimeEquals(_ expectedHex: String, _ actualHex: String) -> Bool {
        let lhs = expectedHex.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let rhs = actualHex.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard isValidSPKIHex(lhs), isValidSPKIHex(rhs) else { return false }
        let lhsBytes = Array(lhs.utf8)
        let rhsBytes = Array(rhs.utf8)
        guard lhsBytes.count == rhsBytes.count else { return false }
        var diff: UInt8 = 0
        for i in 0..<lhsBytes.count {
            diff |= lhsBytes[i] ^ rhsBytes[i]
        }
        return diff == 0
    }

    private static func parseTLV(_ bytes: [UInt8], at start: Int, limit: Int? = nil) throws -> TLV {
        let end = limit ?? bytes.count
        guard start < end, start >= 0 else { throw RelayBoxSPKIError.truncated }

        let tag = bytes[start]
        // Reject high-tag-number multi-byte tags (not used for X.509 Certificate TBSCertificate top-level fields)
        if (tag & 0x1F) == 0x1F {
            throw RelayBoxSPKIError.invalidDER
        }

        let lenIndex = start + 1
        guard lenIndex < end else { throw RelayBoxSPKIError.truncated }
        let firstLen = bytes[lenIndex]

        let length: Int
        let contentStart: Int

        if (firstLen & 0x80) == 0 {
            length = Int(firstLen)
            contentStart = lenIndex + 1
        } else {
            let numLenBytes = Int(firstLen & 0x7F)
            // Indefinite length (0x80) or absurd length-of-length (> 4 bytes) rejected.
            guard numLenBytes >= 1, numLenBytes <= 4 else {
                throw RelayBoxSPKIError.nonCanonicalLength
            }
            guard lenIndex + 1 + numLenBytes <= end else {
                throw RelayBoxSPKIError.truncated
            }
            // Reject leading zero byte in long-form length (non-canonical DER).
            guard bytes[lenIndex + 1] != 0 else {
                throw RelayBoxSPKIError.nonCanonicalLength
            }
            var decoded = 0
            for i in 0..<numLenBytes {
                decoded = (decoded << 8) | Int(bytes[lenIndex + 1 + i])
            }
            // Long form must only be used for lengths >= 128.
            guard decoded >= 128 else {
                throw RelayBoxSPKIError.nonCanonicalLength
            }
            length = decoded
            contentStart = lenIndex + 1 + numLenBytes
        }

        guard contentStart <= end, length <= end - contentStart else {
            throw RelayBoxSPKIError.truncated
        }
        let contentEnd = contentStart + length
        return TLV(tag: tag, fullRange: start..<contentEnd, contentRange: contentStart..<contentEnd)
    }
}
