import CryptoKit
import Foundation
import Security

public struct OIDCConfiguration: Sendable {
    public let issuer: URL
    public let clientID: String
    public let redirectURI: URL
    public let scopes: [String]

    public init(issuer: URL, clientID: String, redirectURI: URL, scopes: [String]) {
        self.issuer = issuer
        self.clientID = clientID
        self.redirectURI = redirectURI
        self.scopes = scopes
    }
}

public protocol OIDCBrowser: Sendable {
    /// Present the authorization URL and return the callback. Report a user dismissal as OIDCError.cancelled.
    @MainActor func authenticate(url: URL, callbackScheme: String) async throws -> URL
}

public struct OIDCCredentials: Codable, Sendable {
    public let accessToken: String
    public let refreshToken: String?
    public let idToken: String?
    public let expiresAt: Date
    public let subject: String

    public init(accessToken: String, refreshToken: String?, idToken: String?, expiresAt: Date, subject: String) {
        self.accessToken = accessToken
        self.refreshToken = refreshToken
        self.idToken = idToken
        self.expiresAt = expiresAt
        self.subject = subject
    }
}

public enum OIDCError: Error, Equatable, Sendable {
    case cancelled
    case invalidGrant
    case invalidConfiguration
    case invalidDiscovery
    case invalidCallback
    case invalidIdentity
    case transport
    case providerUnavailable
    case providerRejected
}

public struct OIDCClient: Sendable {
    private let configuration: OIDCConfiguration
    private let transport: @Sendable (URLRequest) async throws -> (Data, HTTPURLResponse)
    private let now: @Sendable () -> Date

    public init(configuration: OIDCConfiguration) {
        let settings = URLSessionConfiguration.ephemeral
        settings.httpShouldSetCookies = false
        settings.httpCookieStorage = nil
        settings.urlCache = nil
        settings.requestCachePolicy = .reloadIgnoringLocalCacheData
        let session = URLSession(configuration: settings)
        self.init(configuration: configuration, transport: { request in
            let (data, response) = try await session.data(for: request, delegate: RejectRedirects())
            guard let response = response as? HTTPURLResponse else { throw OIDCError.transport }
            return (data, response)
        })
    }

    /// Supplies an HTTP transport and clock for fixtures. The transport must enforce TLS and decline redirects.
    public init(
        configuration: OIDCConfiguration,
        transport: @escaping @Sendable (URLRequest) async throws -> (Data, HTTPURLResponse),
        now: @escaping @Sendable () -> Date = Date.init
    ) {
        self.configuration = configuration
        self.transport = transport
        self.now = now
    }

    public func signIn(using browser: any OIDCBrowser) async throws -> OIDCCredentials {
        guard let redirect = URLComponents(url: configuration.redirectURI, resolvingAgainstBaseURL: false),
              let scheme = redirect.scheme, redirect.user == nil, redirect.password == nil,
              redirect.fragment == nil, redirect.query == nil,
              configuration.scopes.contains("openid") else {
            throw OIDCError.invalidConfiguration
        }
        let discovery = try await discover()
        let verifier = try Self.randomValue()
        let state = try Self.randomValue()
        let nonce = try Self.randomValue()
        let authorizationURL = try Self.appending([
            ("response_type", "code"),
            ("client_id", configuration.clientID),
            ("redirect_uri", configuration.redirectURI.absoluteString),
            ("scope", configuration.scopes.joined(separator: " ")),
            ("state", state),
            ("nonce", nonce),
            ("code_challenge", Data(SHA256.hash(data: Data(verifier.utf8))).base64URL),
            ("code_challenge_method", "S256")
        ], to: discovery.authorizationEndpoint)
        let callback: URL
        do {
            callback = try await browser.authenticate(url: authorizationURL, callbackScheme: scheme)
            try Task.checkCancellation()
        } catch {
            throw Self.mapExternalError(error)
        }
        let code = try authorizationCode(from: callback, state: state, discovery: discovery)
        return try await exchange([
            ("grant_type", "authorization_code"),
            ("code", code),
            ("code_verifier", verifier),
            ("redirect_uri", configuration.redirectURI.absoluteString)
        ], discovery: discovery, nonce: nonce, previous: nil)
    }

    public func refresh(_ credentials: OIDCCredentials) async throws -> OIDCCredentials {
        guard let token = credentials.refreshToken, !token.isEmpty else { throw OIDCError.invalidGrant }
        guard !credentials.subject.isEmpty else { throw OIDCError.invalidIdentity }
        let discovery = try await discover()
        return try await exchange([
            ("grant_type", "refresh_token"),
            ("refresh_token", token)
        ], discovery: discovery, nonce: nil, previous: credentials)
    }

    public func revoke(refreshToken: String) async throws {
        guard !refreshToken.isEmpty else { throw OIDCError.invalidGrant }
        let discovery = try await discover()
        guard let endpoint = discovery.revocationEndpoint else { throw OIDCError.invalidDiscovery }
        try await revoke(refreshToken, at: endpoint)
    }

    public func endSessionURL(idToken: String?, postLogoutRedirectURI: URL) async throws -> URL {
        guard let redirect = URLComponents(url: postLogoutRedirectURI, resolvingAgainstBaseURL: false),
              redirect.scheme != nil, redirect.fragment == nil, redirect.user == nil, redirect.password == nil else {
            throw OIDCError.invalidConfiguration
        }
        let discovery = try await discover()
        guard let endpoint = discovery.endSessionEndpoint else { throw OIDCError.invalidDiscovery }
        var parameters = [
            ("client_id", configuration.clientID),
            ("post_logout_redirect_uri", postLogoutRedirectURI.absoluteString)
        ]
        if let idToken, !idToken.isEmpty {
            parameters.append(("id_token_hint", idToken))
        }
        return try Self.appending(parameters, to: endpoint)
    }

    private func discover() async throws -> Discovery {
        let issuer = configuration.issuer
        guard Self.isHTTPS(issuer), issuer.query == nil, !configuration.clientID.isEmpty else {
            throw OIDCError.invalidConfiguration
        }
        let request = URLRequest(url: issuer.appendingPathComponent(".well-known/openid-configuration"))
        let data = try await send(request)
        guard let doc = try? JSONDecoder().decode(Discovery.self, from: data),
              doc.issuer.utf8.elementsEqual(issuer.absoluteString.utf8),
              [doc.authorizationEndpoint, doc.tokenEndpoint, doc.jwksURI, doc.revocationEndpoint,
               doc.endSessionEndpoint].compactMap({ $0 }).allSatisfy(Self.isHTTPS),
              doc.codeChallengeMethods?.contains("S256") ?? true,
              doc.idTokenSigningAlgorithms?.contains("RS256") ?? true else {
            throw OIDCError.invalidDiscovery
        }
        return doc
    }

    private func authorizationCode(from callback: URL, state: String, discovery: Discovery) throws -> String {
        guard var parts = URLComponents(url: callback, resolvingAgainstBaseURL: false),
              parts.fragment == nil, let query = parts.percentEncodedQuery else {
            throw OIDCError.invalidCallback
        }
        parts.percentEncodedQuery = query.replacingOccurrences(of: "+", with: "%20")
        let items = parts.queryItems ?? []
        parts.percentEncodedQuery = nil
        guard parts.string?.utf8.elementsEqual(configuration.redirectURI.absoluteString.utf8) == true else {
            throw OIDCError.invalidCallback
        }

        let states = items.filter { $0.name == "state" }
        let issuers = items.filter { $0.name == "iss" }
        let errors = items.filter { $0.name == "error" }
        let codes = items.filter { $0.name == "code" }
        guard states.count == 1, states[0].value == state,
              issuers.count <= 1, errors.count <= 1, codes.count <= 1,
              issuers.isEmpty
                ? discovery.authorizationResponseIssuerSupported != true
                : issuers[0].value?.utf8.elementsEqual(discovery.issuer.utf8) == true else {
            throw OIDCError.invalidCallback
        }
        if let error = errors.first {
            guard codes.isEmpty, let value = error.value, !value.isEmpty else { throw OIDCError.invalidCallback }
            if value == "server_error" || value == "temporarily_unavailable" { throw OIDCError.providerUnavailable }
            throw OIDCError.providerRejected
        }
        guard let code = codes.first?.value, !code.isEmpty else { throw OIDCError.invalidCallback }
        return code
    }

    private func exchange(
        _ parameters: [(String, String)], discovery: Discovery, nonce: String?, previous: OIDCCredentials?
    ) async throws -> OIDCCredentials {
        let data = try await send(form(parameters, to: discovery.tokenEndpoint), tokenExchange: true)
        let receivedAt = now()
        guard let result = try? JSONDecoder().decode(TokenResponse.self, from: data),
              !result.accessToken.isEmpty, result.tokenType.lowercased() == "bearer",
              result.refreshToken?.isEmpty != true,
              result.expiresIn.isFinite, result.expiresIn > 0,
              receivedAt.addingTimeInterval(result.expiresIn).timeIntervalSince1970.isFinite else {
            throw OIDCError.providerRejected
        }
        let subject: String
        do {
            subject = try await verifiedSubject(result, discovery: discovery, nonce: nonce, previous: previous)
        } catch OIDCError.invalidIdentity {
            if previous == nil, let token = result.refreshToken, let endpoint = discovery.revocationEndpoint {
                try? await revoke(token, at: endpoint)
            }
            throw OIDCError.invalidIdentity
        }
        return OIDCCredentials(
            accessToken: result.accessToken,
            refreshToken: result.refreshToken ?? previous?.refreshToken,
            idToken: result.idToken ?? previous?.idToken,
            expiresAt: receivedAt.addingTimeInterval(result.expiresIn),
            subject: subject
        )
    }

    private func verifiedSubject(
        _ result: TokenResponse, discovery: Discovery, nonce: String?, previous: OIDCCredentials?
    ) async throws -> String {
        if let token = result.idToken {
            let keyData = try await send(URLRequest(url: discovery.jwksURI))
            guard let keys = try? JSONDecoder().decode(JWKS.self, from: keyData) else { throw OIDCError.invalidIdentity }
            let claims = try IDToken.verify(token, keys: keys, issuer: discovery.issuer,
                                            clientID: configuration.clientID, accessToken: result.accessToken, now: now())
            if let previous {
                guard claims.sub.utf8.elementsEqual(previous.subject.utf8) else { throw OIDCError.invalidIdentity }
                if let replacementNonce = claims.nonce {
                    guard let oldToken = previous.idToken,
                          let originalNonce = IDToken.payload(oldToken)?.nonce,
                          replacementNonce.utf8.elementsEqual(originalNonce.utf8) else {
                        throw OIDCError.invalidIdentity
                    }
                }
            } else if claims.nonce != nonce {
                throw OIDCError.invalidIdentity
            }
            return claims.sub
        }
        guard let previous else { throw OIDCError.invalidIdentity }
        return previous.subject
    }

    private func revoke(_ token: String, at endpoint: URL) async throws {
        _ = try await send(form([
            ("token", token),
            ("token_type_hint", "refresh_token")
        ], to: endpoint))
    }

    private func form(_ parameters: [(String, String)], to endpoint: URL) -> URLRequest {
        var request = URLRequest(url: endpoint)
        request.httpMethod = "POST"
        request.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
        let query = Self.encode(parameters + [("client_id", configuration.clientID)])
        request.httpBody = Data(query.replacingOccurrences(of: "%20", with: "+").utf8)
        return request
    }

    private func send(_ request: URLRequest, tokenExchange: Bool = false) async throws -> Data {
        var request = request
        request.httpShouldHandleCookies = false
        let data: Data
        let response: HTTPURLResponse
        do {
            try Task.checkCancellation()
            (data, response) = try await transport(request)
            try Task.checkCancellation()
        } catch {
            throw Self.mapExternalError(error)
        }

        if request.httpMethod == "POST", !tokenExchange, (200..<300).contains(response.statusCode) { return data }
        if response.statusCode == 200 { return data }
        if response.statusCode == 429 || (500..<600).contains(response.statusCode) {
            throw OIDCError.providerUnavailable
        }
        if response.statusCode == 400,
           let error = try? JSONDecoder().decode(OAuthFailure.self, from: data) {
            if tokenExchange, error.error == "invalid_grant" { throw OIDCError.invalidGrant }
            if error.error == "temporarily_unavailable" || error.error == "server_error" {
                throw OIDCError.providerUnavailable
            }
        }
        throw OIDCError.providerRejected
    }

    private static func mapExternalError(_ error: any Error) -> OIDCError {
        if Task.isCancelled || error is CancellationError || (error as? URLError)?.code == .cancelled {
            return .cancelled
        }
        return (error as? OIDCError) ?? .transport
    }

    private static func isHTTPS(_ url: URL) -> Bool {
        url.scheme?.lowercased() == "https" && url.host?.isEmpty == false
            && url.user == nil && url.password == nil && url.fragment == nil
    }

    private static func randomValue() throws -> String {
        var bytes = [UInt8](repeating: 0, count: 32)
        guard SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes) == errSecSuccess else {
            throw OIDCError.transport
        }
        return Data(bytes).base64URL
    }

    private static func appending(_ parameters: [(String, String)], to endpoint: URL) throws -> URL {
        guard var parts = URLComponents(url: endpoint, resolvingAgainstBaseURL: false),
              Set(parts.queryItems?.map(\.name) ?? []).isDisjoint(with: parameters.map(\.0)) else {
            throw OIDCError.invalidDiscovery
        }
        let query = encode(parameters)
        parts.percentEncodedQuery = [parts.percentEncodedQuery, query].compactMap { $0 }.filter { !$0.isEmpty }
            .joined(separator: "&")
        guard let url = parts.url else { throw OIDCError.invalidDiscovery }
        return url
    }

    private static func encode(_ parameters: [(String, String)]) -> String {
        let unreserved = CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")
        return parameters.map { key, value in
            // With the fixed ASCII allowlist, all Unicode scalar values are encodable.
            "\(key.addingPercentEncoding(withAllowedCharacters: unreserved)!)=\(value.addingPercentEncoding(withAllowedCharacters: unreserved)!)"
        }.joined(separator: "&")
    }
}

private struct Discovery: Decodable {
    let issuer: String
    let authorizationEndpoint: URL
    let tokenEndpoint: URL
    let jwksURI: URL
    let revocationEndpoint: URL?
    let endSessionEndpoint: URL?
    let codeChallengeMethods: [String]?
    let idTokenSigningAlgorithms: [String]?
    let authorizationResponseIssuerSupported: Bool?

    enum CodingKeys: String, CodingKey {
        case issuer
        case authorizationEndpoint = "authorization_endpoint"
        case tokenEndpoint = "token_endpoint"
        case jwksURI = "jwks_uri"
        case revocationEndpoint = "revocation_endpoint"
        case endSessionEndpoint = "end_session_endpoint"
        case codeChallengeMethods = "code_challenge_methods_supported"
        case idTokenSigningAlgorithms = "id_token_signing_alg_values_supported"
        case authorizationResponseIssuerSupported = "authorization_response_iss_parameter_supported"
    }
}

private struct TokenResponse: Decodable {
    let accessToken: String
    let refreshToken: String?
    let idToken: String?
    let expiresIn: TimeInterval
    let tokenType: String

    enum CodingKeys: String, CodingKey {
        case accessToken = "access_token"
        case refreshToken = "refresh_token"
        case idToken = "id_token"
        case expiresIn = "expires_in"
        case tokenType = "token_type"
    }
}

private struct OAuthFailure: Decodable {
    let error: String
}

private final class RejectRedirects: NSObject, URLSessionTaskDelegate {
    func urlSession(
        _ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void
    ) {
        completionHandler(nil)
    }
}
