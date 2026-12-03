import CryptoKit
import Foundation
import Security

struct JWKS: Decodable {
    struct Key: Decodable {
        let kty: String
        let kid: String?
        let alg: String?
        let use: String?
        let keyOps: [String]?
        let n: String?
        let e: String?

        enum CodingKeys: String, CodingKey {
            case kty, kid, alg, use, n, e
            case keyOps = "key_ops"
        }
    }

    let keys: [Key]
}

enum IDToken {
    struct Claims: Decodable {
        struct Audience: Decodable {
            let values: [String]

            init(from decoder: Decoder) throws {
                let container = try decoder.singleValueContainer()
                if let single = try? container.decode(String.self) {
                    values = [single]
                } else {
                    values = try container.decode([String].self)
                }
            }
        }

        let iss: String
        let sub: String
        let aud: Audience
        let azp: String?
        let exp: TimeInterval
        let iat: TimeInterval
        let nbf: TimeInterval?
        let nonce: String?
        let atHash: String?

        enum CodingKeys: String, CodingKey {
            case iss, sub, aud, azp, exp, iat, nbf, nonce
            case atHash = "at_hash"
        }
    }

    private struct Header: Decodable {
        let alg: String
        let kid: String
        let crit: [String]?
        let b64: Bool?
    }

    // Only used to compare the nonce with a previously verified token in app-owned storage.
    static func payload(_ token: String) -> Claims? {
        let parts = token.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 3, let data = Data(base64URL: parts[1]) else { return nil }
        return try? JSONDecoder().decode(Claims.self, from: data)
    }

    static func verify(
        _ token: String, keys: JWKS, issuer: String, clientID: String, accessToken: String, now: Date
    ) throws -> Claims {
        let parts = token.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 3,
              let headerData = Data(base64URL: parts[0]),
              let signature = Data(base64URL: parts[2]),
              let header = try? JSONDecoder().decode(Header.self, from: headerData),
              header.alg == "RS256", !header.kid.isEmpty, header.crit == nil, header.b64 != false else {
            throw OIDCError.invalidIdentity
        }

        let matches = keys.keys.filter {
            $0.kid?.utf8.elementsEqual(header.kid.utf8) == true && $0.kty == "RSA"
                && ($0.alg == nil || $0.alg == "RS256") && ($0.use == nil || $0.use == "sig")
                && ($0.keyOps?.contains("verify") ?? true)
        }
        guard matches.count == 1, let match = matches.first, let key = rsaKey(match),
              SecKeyVerifySignature(key, .rsaSignatureMessagePKCS1v15SHA256,
                                    Data("\(parts[0]).\(parts[1])".utf8) as CFData, signature as CFData, nil) else {
            throw OIDCError.invalidIdentity
        }

        let instant = now.timeIntervalSince1970
        let clockSkew: TimeInterval = 60
        guard let claims = payload(token), claims.iss.utf8.elementsEqual(issuer.utf8), !claims.sub.isEmpty,
              claims.aud.values.contains(where: { $0.utf8.elementsEqual(clientID.utf8) }),
              claims.azp?.utf8.elementsEqual(clientID.utf8) ?? (claims.aud.values.count == 1),
              claims.exp.isFinite, claims.iat.isFinite, claims.exp > instant,
              claims.iat <= instant + clockSkew, claims.iat < claims.exp,
              claims.nbf.map({ $0.isFinite && $0 <= instant + clockSkew && $0 < claims.exp }) ?? true else {
            throw OIDCError.invalidIdentity
        }

        if let atHash = claims.atHash {
            let expected = Data(SHA256.hash(data: Data(accessToken.utf8)).prefix(16)).base64URL
            guard atHash == expected else { throw OIDCError.invalidIdentity }
        }
        return claims
    }

    private static func rsaKey(_ jwk: JWKS.Key) -> SecKey? {
        guard let modulus = jwk.n.flatMap({ Data(base64URL: $0) }),
              let exponent = jwk.e.flatMap({ Data(base64URL: $0) }),
              let first = modulus.first, first != 0, let exponentFirst = exponent.first, exponentFirst != 0,
              (modulus.count - 1) * 8 + (8 - first.leadingZeroBitCount) >= 2048 else {
            return nil
        }
        let integers = derInteger(modulus) + derInteger(exponent)
        let bytes = Data([0x30]) + derLength(integers.count) + integers
        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
            kSecAttrKeyClass as String: kSecAttrKeyClassPublic
        ]
        return SecKeyCreateWithData(bytes as CFData, attributes as CFDictionary, nil)
    }

    private static func derInteger(_ bytes: Data) -> Data {
        let positive = bytes[bytes.startIndex] & 0x80 != 0 ? Data([0]) + bytes : bytes
        return Data([0x02]) + derLength(positive.count) + positive
    }

    private static func derLength(_ count: Int) -> Data {
        if count < 128 { return Data([UInt8(count)]) }
        var value = count
        var bytes: [UInt8] = []
        while value > 0 {
            bytes.insert(UInt8(truncatingIfNeeded: value), at: 0)
            value >>= 8
        }
        return Data([0x80 | UInt8(bytes.count)] + bytes)
    }
}

extension Data {
    var base64URL: String {
        base64EncodedString().replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    init?(base64URL value: some StringProtocol) {
        guard !value.isEmpty, value.utf8.allSatisfy({
            (65...90).contains($0) || (97...122).contains($0) || (48...57).contains($0) || $0 == 45 || $0 == 95
        }) else { return nil }

        let standard = value.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        let padded = standard + String(repeating: "=", count: (4 - standard.utf8.count % 4) % 4)
        guard let decoded = Data(base64Encoded: padded), decoded.base64URL == value else { return nil }
        self = decoded
    }
}
