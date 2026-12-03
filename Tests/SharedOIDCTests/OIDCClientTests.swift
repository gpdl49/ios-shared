import CryptoKit
import Foundation
import Security
import Testing
@testable import SharedOIDC

private let issuer = "https://identity.example/tenant"
private let clientID = "native-app"
private let redirect = "example.app://oauth/callback"
private let instant = Date(timeIntervalSince1970: 1_800_000_000)

struct OIDCClientTests {
    @Test(arguments: [
        ("https://identity.example/tenant/", "https://identity.example/token"),
        ("https://IDENTITY.example/tenant", "https://identity.example/token"),
        (issuer, "http://identity.example/token"),
        (issuer, "/token"),
        (issuer, "https://user@identity.example/token"),
        (issuer, "https://identity.example/token#fragment")
    ])
    func rejectsUntrustedDiscovery(documentIssuer: String, endpoint: String) async throws {
        let client = makeClient { request in
            #expect(request.url?.absoluteString == issuer + "/.well-known/openid-configuration")
            return try response(request, body: discovery(issuer: documentIssuer, tokenEndpoint: endpoint))
        }
        await #expect(throws: OIDCError.invalidDiscovery) { try await client.refresh(previousCredentials()) }
    }

    @Test func rejectsNonHTTPSIssuerBeforeTransport() async throws {
        let client = makeClient(issuerURL: "http://identity.example") { _ in
            Issue.record("Invalid issuer reached the transport")
            throw OIDCError.transport
        }
        await #expect(throws: OIDCError.invalidConfiguration) { try await client.refresh(previousCredentials()) }
    }

    @Test func signsInWithPKCEAndVerifiedIdentity() async throws {
        let signer = try TokenSigner()
        let client = makeClient { request in
            switch request.url?.path {
            case "/tenant/.well-known/openid-configuration":
                return try response(request, body: discovery(issuerParameter: true))
            case "/token":
                let form = try formFields(request)
                let verifier = try #require(form["code_verifier"])
                let codeParts = try #require(form["code"]).split(separator: "|")
                try #require(codeParts.count == 3)
                #expect(codeParts[0] == "code+ &/=")
                #expect(Data(SHA256.hash(data: Data(verifier.utf8))).base64URL == codeParts[1])
                #expect(verifier.utf8.count == 43)
                #expect(form["grant_type"] == "authorization_code")
                #expect(form["client_id"] == clientID)
                #expect(form["redirect_uri"] == redirect)
                let jwt = try signer.token(nonce: String(codeParts[2]), atHash: accessHash)
                return try response(request, body: tokenResponse(refresh: "refresh", idToken: jwt))
            case "/keys":
                return try response(request, data: signer.jwks)
            default:
                Issue.record("Unexpected endpoint \(request.url?.path ?? "")")
                throw OIDCError.transport
            }
        }

        let credentials = try await client.signIn(using: Browser { url, scheme in
            let fields = queryFields(url)
            #expect(scheme == "example.app")
            #expect(fields["client_id"] == clientID)
            #expect(fields["redirect_uri"] == redirect)
            #expect(fields["response_type"] == "code")
            #expect(fields["scope"] == "openid email profile offline_access urn:project:aud")
            #expect(fields["code_challenge_method"] == "S256")
            #expect(fields["provider-option"] == "enabled")
            let nonce = try #require(fields["nonce"])
            let state = try #require(fields["state"])
            let challenge = try #require(fields["code_challenge"])
            #expect(Set([nonce, state, challenge]).count == 3)
            #expect(state.utf8.count == 43)
            return callback(items: [("state", state), ("iss", issuer), ("code", "code+ &/=|\(challenge)|\(nonce)")])
        })

        #expect(credentials.subject == "account")
        #expect(credentials.refreshToken == "refresh")
        #expect(credentials.idToken != nil)
        #expect(credentials.accessToken == "access")
        #expect(credentials.expiresAt == instant.addingTimeInterval(3600))
        let decoded = try JSONDecoder().decode(OIDCCredentials.self, from: JSONEncoder().encode(credentials))
        #expect(decoded.subject == credentials.subject)
    }

    enum BadCallback: CaseIterable {
        case scheme, host, path, escapedPath, user, port, fragment, state, duplicateState
        case duplicateCode, missingCode, wrongIssuer, duplicateIssuer, missingIssuer, codeAndError
    }

    @Test(arguments: BadCallback.allCases)
    func rejectsInvalidCallbacksBeforeExchange(_ fault: BadCallback) async throws {
        await #expect(throws: OIDCError.invalidCallback) {
            try await discoveryOnlyClient().signIn(using: Browser { url, _ in
                let state = try #require(queryFields(url)["state"])
                var items = [("state", state), ("code", "code"), ("iss", issuer)]
                var target = redirect
                switch fault {
                case .scheme: target = "other.app://oauth/callback"
                case .host: target = "example.app://wrong/callback"
                case .path: target = "example.app://oauth/other"
                case .escapedPath: target = "example.app://oauth/%63allback"
                case .user: target = "example.app://user@oauth/callback"
                case .port: target = "example.app://oauth:42/callback"
                case .fragment: break
                case .state: items[0].1 = "wrong"
                case .duplicateState: items.append(("state", state))
                case .duplicateCode: items.append(("code", "code"))
                case .missingCode: items.remove(at: 1)
                case .wrongIssuer: items[2].1 = "https://other.example"
                case .duplicateIssuer: items.append(("iss", issuer))
                case .missingIssuer: items.remove(at: 2)
                case .codeAndError: items.append(("error", "access_denied"))
                }
                return callback(target: target, items: items, fragment: fault == .fragment ? "fragment" : nil)
            })
        }
    }

    @Test func mapsBrowserCancellationAndProviderErrors() async throws {
        let client = discoveryOnlyClient()
        await #expect(throws: OIDCError.cancelled) {
            try await client.signIn(using: Browser { _, _ in throw CancellationError() })
        }
        await #expect(throws: OIDCError.cancelled) {
            try await client.signIn(using: Browser { _, _ in throw OIDCError.cancelled })
        }
        await #expect(throws: OIDCError.providerRejected) {
            try await client.signIn(using: Browser { url, _ in
                let state = try #require(queryFields(url)["state"])
                return callback(items: [("state", state), ("iss", issuer), ("error", "access_denied")])
            })
        }
        await #expect(throws: OIDCError.invalidCallback) {
            try await client.signIn(using: Browser { _, _ in
                callback(items: [("state", "wrong"), ("iss", issuer), ("error", "access_denied")])
            })
        }
    }

    @Test func rejectsWrongSignInNonceAndRevokesNewRefreshToken() async throws {
        let signer = try TokenSigner()
        let jwt = try signer.token(nonce: "wrong")
        let revocations = Counter()
        let client = makeClient { request in
            switch request.url?.path {
            case "/token": return try response(request, body: tokenResponse(refresh: "new+/=", idToken: jwt))
            case "/keys": return try response(request, data: signer.jwks)
            case "/revoke":
                let fields = try formFields(request)
                #expect(fields == ["client_id": clientID, "token": "new+/=", "token_type_hint": "refresh_token"])
                await revocations.increment()
                return try response(request, status: 503, data: Data())
            default: return try response(request, body: discovery())
            }
        }
        await #expect(throws: OIDCError.invalidIdentity) {
            try await client.signIn(using: Browser { url, _ in
                let state = try #require(queryFields(url)["state"])
                return callback(items: [("state", state), ("code", "code")])
            })
        }
        #expect(await revocations.value == 1)
    }

    @Test func refreshKeepsStoredTokensWhenProviderOmitsReplacements() async throws {
        let original = previousCredentials(idToken: "previously-verified")
        let client = refreshClient(body: tokenResponse())
        let renewed = try await client.refresh(original)
        #expect(renewed.accessToken == "access")
        #expect(renewed.refreshToken == original.refreshToken)
        #expect(renewed.idToken == original.idToken)
        #expect(renewed.subject == original.subject)
        #expect(renewed.expiresAt == instant.addingTimeInterval(3600))
    }

    @Test func refreshVerifiesReplacementAndAcceptsRotation() async throws {
        let signer = try TokenSigner()
        let jwt = try signer.token()
        let client = refreshClient(body: tokenResponse(refresh: "rotated", idToken: jwt), keys: signer.jwks)
        let renewed = try await client.refresh(previousCredentials())
        #expect(renewed.refreshToken == "rotated")
        #expect(renewed.idToken == jwt)
        #expect(renewed.subject == "account")
    }

    @Test func refreshRejectsSubjectChangeAndChecksReplacementNonce() async throws {
        let signer = try TokenSigner()
        let original = previousCredentials(idToken: try signer.token(nonce: "original"))
        let sameNonce = try signer.token(nonce: "original")
        let allowed = refreshClient(body: tokenResponse(idToken: sameNonce), keys: signer.jwks)
        #expect(try await allowed.refresh(original).idToken == sameNonce)

        for token in [try signer.token(subject: "other"), try signer.token(nonce: "mismatch"), "malformed"] {
            let client = refreshClient(body: tokenResponse(idToken: token), keys: signer.jwks)
            await #expect(throws: OIDCError.invalidIdentity) { try await client.refresh(original) }
        }
    }

    @Test(arguments: [
        (400, "invalid_grant", OIDCError.invalidGrant),
        (400, "invalid_client", OIDCError.providerRejected),
        (400, "temporarily_unavailable", OIDCError.providerUnavailable),
        (429, "invalid_grant", OIDCError.providerUnavailable),
        (503, "invalid_grant", OIDCError.providerUnavailable),
        (307, "invalid_grant", OIDCError.providerRejected)
    ])
    func categorizesRefreshFailures(status: Int, code: String, expected: OIDCError) async throws {
        let client = refreshClient(body: ["error": code], status: status)
        await #expect(throws: expected) { try await client.refresh(previousCredentials()) }
    }

    @Test func classifiesTransportErrors() async throws {
        for (urlError, expected) in [(URLError.timedOut, OIDCError.transport), (.cancelled, .cancelled)] {
            let client = makeClient { _ in throw URLError(urlError) }
            await #expect(throws: expected) { try await client.refresh(previousCredentials()) }
        }
    }

    @Test func revokeAndBuildEndSessionURLFromDiscovery() async throws {
        let client = makeClient { request in
            if request.url?.path == "/revoke" {
                #expect(try formFields(request) == ["client_id": clientID, "token": "refresh+ &", "token_type_hint": "refresh_token"])
                return try response(request, status: 204, data: Data())
            }
            return try response(request, body: discovery())
        }
        try await client.revoke(refreshToken: "refresh+ &")
        let logout = URL(string: "example.app://oauth/logout")!
        let url = try await client.endSessionURL(idToken: "hint", postLogoutRedirectURI: logout)
        #expect(url.path == "/logout")
        #expect(queryFields(url) == [
            "client_id": clientID, "post_logout_redirect_uri": logout.absoluteString, "id_token_hint": "hint"
        ])
        let withoutHint = try await client.endSessionURL(idToken: nil, postLogoutRedirectURI: logout)
        #expect(queryFields(withoutHint)["id_token_hint"] == nil)
    }

    @Test func rejectsInvalidSignedClaimsAndSignature() throws {
        let signer = try TokenSigner()
        let keys = try JSONDecoder().decode(JWKS.self, from: signer.jwks)
        let valid = try signer.token(audience: [clientID, "project"], authorizedParty: clientID, atHash: accessHash)
        let claims = try IDToken.verify(valid, keys: keys, issuer: issuer, clientID: clientID, accessToken: "access", now: instant)
        #expect(claims.sub == "account")

        let parts = valid.split(separator: ".")
        let tamperedSignature = Data(repeating: 0, count: 256).base64URL
        let badTokens = [
            try signer.token(issuer: issuer + "/"),
            try signer.token(subject: ""),
            try signer.token(audience: "other"),
            try signer.token(audience: [clientID, "project"]),
            try signer.token(authorizedParty: "other"),
            try signer.token(expiryOffset: 0),
            try signer.token(issuedOffset: 61),
            try signer.token(notBeforeOffset: 61),
            try signer.token(atHash: "wrong"),
            try signer.token(algorithm: "HS256"),
            try signer.token(keyID: "unknown"),
            "\(parts[0]).\(parts[1]).\(tamperedSignature)"
        ]
        for token in badTokens {
            #expect(throws: OIDCError.invalidIdentity) {
                try IDToken.verify(token, keys: keys, issuer: issuer, clientID: clientID, accessToken: "access", now: instant)
            }
        }
        #expect(throws: OIDCError.invalidIdentity) {
            try IDToken.verify(valid, keys: JWKS(keys: keys.keys + keys.keys), issuer: issuer,
                               clientID: clientID, accessToken: "access", now: instant)
        }
    }
}

private struct Browser: OIDCBrowser {
    let run: @MainActor @Sendable (URL, String) throws -> URL

    @MainActor func authenticate(url: URL, callbackScheme: String) async throws -> URL {
        try run(url, callbackScheme)
    }
}

private actor Counter {
    private(set) var value = 0
    func increment() { value += 1 }
}

private func callback(target: String = redirect, items: [(String, String)], fragment: String? = nil) -> URL {
    var parts = URLComponents(string: target)!
    parts.queryItems = items.map { URLQueryItem(name: $0, value: $1) }
    parts.percentEncodedQuery = parts.percentEncodedQuery?.replacingOccurrences(of: "+", with: "%2B")
    parts.fragment = fragment
    return parts.url!
}

private func queryFields(_ url: URL) -> [String: String] {
    Dictionary(uniqueKeysWithValues: (URLComponents(url: url, resolvingAgainstBaseURL: false)?.queryItems ?? [])
        .map { ($0.name, $0.value ?? "") })
}

private func formFields(_ request: URLRequest) throws -> [String: String] {
    #expect(request.httpMethod == "POST")
    #expect(request.value(forHTTPHeaderField: "Content-Type") == "application/x-www-form-urlencoded")
    let data = try #require(request.httpBody)
    let form = String(decoding: data, as: UTF8.self).replacingOccurrences(of: "+", with: "%20")
    return queryFields(try #require(URL(string: "https://form.example/?\(form)")))
}

private func makeClient(
    issuerURL: String = issuer, transport: @escaping @Sendable (URLRequest) async throws -> (Data, HTTPURLResponse)
) -> OIDCClient {
    OIDCClient(configuration: OIDCConfiguration(
        issuer: URL(string: issuerURL)!, clientID: clientID, redirectURI: URL(string: redirect)!,
        scopes: ["openid", "email", "profile", "offline_access", "urn:project:aud"]
    ), transport: transport, now: { instant })
}

private func discoveryOnlyClient() -> OIDCClient {
    makeClient { request in
        try #require(request.url?.path == "/tenant/.well-known/openid-configuration")
        return try response(request, body: discovery(issuerParameter: true))
    }
}

private func refreshClient(body: [String: any Sendable], status: Int = 200, keys: Data? = nil) -> OIDCClient {
    makeClient { request in
        switch request.url?.path {
        case "/tenant/.well-known/openid-configuration":
            return try response(request, body: discovery())
        case "/token":
            #expect(try formFields(request) == [
                "client_id": clientID, "grant_type": "refresh_token", "refresh_token": "stored+/="
            ])
            return try response(request, status: status, body: body)
        case "/keys":
            return try response(request, data: #require(keys))
        default:
            Issue.record("Unexpected endpoint \(request.url?.path ?? "")")
            throw OIDCError.transport
        }
    }
}

private func previousCredentials(idToken: String? = nil) -> OIDCCredentials {
    OIDCCredentials(accessToken: "previous", refreshToken: "stored+/=", idToken: idToken, expiresAt: instant, subject: "account")
}

private func discovery(
    issuer: String = issuer, tokenEndpoint: String = "https://identity.example/token", issuerParameter: Bool = false
) -> [String: any Sendable] {
    [
        "issuer": issuer,
        "authorization_endpoint": "https://identity.example/authorize?provider-option=enabled",
        "token_endpoint": tokenEndpoint,
        "jwks_uri": "https://identity.example/keys",
        "revocation_endpoint": "https://identity.example/revoke",
        "end_session_endpoint": "https://identity.example/logout",
        "code_challenge_methods_supported": ["S256"],
        "id_token_signing_alg_values_supported": ["RS256"],
        "authorization_response_iss_parameter_supported": issuerParameter
    ]
}

private func tokenResponse(refresh: String? = nil, idToken: String? = nil) -> [String: any Sendable] {
    var body: [String: any Sendable] = ["access_token": "access", "expires_in": 3600, "token_type": "Bearer"]
    body["refresh_token"] = refresh
    body["id_token"] = idToken
    return body
}

private func response(_ request: URLRequest, status: Int = 200, body: [String: any Sendable]) throws -> (Data, HTTPURLResponse) {
    try response(request, status: status, data: JSONSerialization.data(withJSONObject: body))
}

private func response(_ request: URLRequest, status: Int = 200, data: Data) throws -> (Data, HTTPURLResponse) {
    #expect(!request.httpShouldHandleCookies)
    let url = try #require(request.url)
    let response = try #require(HTTPURLResponse(url: url, statusCode: status,
                                                httpVersion: "HTTP/1.1", headerFields: nil))
    return (data, response)
}

private var accessHash: String {
    Data(SHA256.hash(data: Data("access".utf8)).prefix(16)).base64URL
}

private struct TokenSigner: Sendable {
    private let privateKeyData: Data
    let jwks: Data

    init() throws {
        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
            kSecAttrKeySizeInBits as String: 2048
        ]
        let privateKey = try #require(SecKeyCreateRandomKey(attributes as CFDictionary, nil))
        let publicKey = try #require(SecKeyCopyPublicKey(privateKey))
        let representation = try #require(SecKeyCopyExternalRepresentation(publicKey, nil)) as Data
        // Security exports the public key as a PKCS #1 sequence of two DER integers.
        let bytes = Array(representation)
        var offset = 0
        func read(_ tag: UInt8) throws -> ArraySlice<UInt8> {
            try #require(bytes[offset] == tag)
            offset += 1
            let first = Int(bytes[offset])
            offset += 1
            var length = first
            if first >= 128 {
                length = 0
                for _ in 0..<(first & 127) {
                    length = length * 256 + Int(bytes[offset])
                    offset += 1
                }
            }
            defer { if tag != 0x30 { offset += length } }
            return bytes[offset..<(offset + length)]
        }
        _ = try read(0x30)
        let modulus = try read(0x02).drop(while: { $0 == 0 })
        let exponent = try read(0x02)
        privateKeyData = try #require(SecKeyCopyExternalRepresentation(privateKey, nil)) as Data
        jwks = try JSONSerialization.data(withJSONObject: ["keys": [[
            "kty": "RSA", "kid": "test-key", "alg": "RS256", "use": "sig",
            "n": Data(modulus).base64URL, "e": Data(exponent).base64URL
        ]]])
    }

    func token(
        issuer: String = issuer, subject: String = "account", audience: any Sendable = clientID,
        authorizedParty: String? = nil, expiryOffset: TimeInterval = 300, issuedOffset: TimeInterval = -10,
        notBeforeOffset: TimeInterval? = nil, nonce: String? = nil, atHash: String? = nil,
        algorithm: String = "RS256", keyID: String = "test-key"
    ) throws -> String {
        var claims: [String: Any] = [
            "iss": issuer, "sub": subject, "aud": audience,
            "exp": instant.timeIntervalSince1970 + expiryOffset,
            "iat": instant.timeIntervalSince1970 + issuedOffset
        ]
        claims["azp"] = authorizedParty
        claims["nonce"] = nonce
        claims["at_hash"] = atHash
        claims["nbf"] = notBeforeOffset.map { instant.timeIntervalSince1970 + $0 }
        let payload = try JSONSerialization.data(withJSONObject: claims).base64URL
        let header = try JSONSerialization.data(withJSONObject: ["alg": algorithm, "kid": keyID]).base64URL
        let message = "\(header).\(payload)"
        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
            kSecAttrKeyClass as String: kSecAttrKeyClassPrivate
        ]
        let key = try #require(SecKeyCreateWithData(privateKeyData as CFData, attributes as CFDictionary, nil))
        let signature = try #require(SecKeyCreateSignature(
            key, .rsaSignatureMessagePKCS1v15SHA256, Data(message.utf8) as CFData, nil
        )) as Data
        return "\(message).\(signature.base64URL)"
    }
}
