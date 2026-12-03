# SharedOIDC

The root Swift package exports the `SharedOIDC` library for iOS 17+ and macOS 14+. It uses Apple platform frameworks and has no external package dependencies. Run its offline fixtures with `swift test` on a Mac.

Configure the client with the app's exact HTTPS issuer, native client ID, callback URL and scopes. Include `openid` for sign-in and the app's registered Zitadel audience and role scopes as needed. The sign-in redirect uses the registered URL without a query or fragment. The browser adapter runs on the main actor and returns the callback URL. A browser adapter using `ASWebAuthenticationSession` should translate `canceledLogin` to `OIDCError.cancelled`.

Discovery endpoints require HTTPS. The default transport disables cookies and declines HTTP redirects. The authorization flow uses S256 PKCE, state and nonce. The package verifies RS256 ID tokens with the discovered JWKS and checks expiry, issuer, audience, authorized party and subject. It checks `at_hash` when supplied and passes the access token through for API requests.

Persist `OIDCCredentials` using app-owned storage. Refresh accepts omitted ID and refresh tokens and retains their previous values. A replacement ID token must verify and match the stored subject. A nonce in a replacement must match the nonce in the previously verified token. If identity verification fails during sign-in, the client attempts to revoke the newly issued refresh token when the provider advertises revocation. Refresh coordination and recovery after token rotation stay with the app.

`revoke(refreshToken:)` uses the discovered revocation endpoint. `endSessionURL(idToken:postLogoutRedirectURI:)` builds the provider logout URL with the app's registered redirect. The caller handles presentation and local session cleanup.

| `OIDCError` | Meaning |
| --- | --- |
| `cancelled` | Browser dismissal or cancellation of the Swift task or URL request. |
| `invalidGrant` | A grant exchange reported `invalid_grant`, or the supplied refresh token was missing or empty. |
| `invalidConfiguration` | The caller's issuer, client ID, redirect or scopes were unusable for the operation. |
| `invalidDiscovery` | Provider metadata was malformed, unsafe, mismatched or missing an endpoint required for the operation. |
| `invalidCallback` | The authorization response failed redirect, state, issuer or response parameter checks. |
| `invalidIdentity` | The signed identity could not be established or did not match the existing session. |
| `transport` | The request or browser failed before a usable response arrived, or secure random generation failed. |
| `providerUnavailable` | The provider returned a temporary error, HTTP 429 or HTTP 5xx. |
| `providerRejected` | The provider rejected the request or returned an unusable OAuth response. |

The additive `OIDCClient(configuration:transport:now:)` initializer accepts a sendable HTTP closure and clock for fixture tests. A custom transport must enforce TLS and decline redirects.
