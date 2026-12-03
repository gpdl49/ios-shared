# Shared iOS

Shared build, release, and native sign-in components for Wardrobe, Jester, and Centerpoint Admin.

- [Reusable workflows](docs/ios-workflows.md) for iPhone and iPad checks, archive verification, and TestFlight delivery.
- [SharedOIDC](docs/shared-oidc.md) Swift package for native sign-in and token exchange, targeting iOS 17 and later.
- [Fixture app](fixtures/ios) for testing the workflow without Apple signing credentials.

Each app owns its runner access, release triggers, signing environment, and Zitadel client configuration. Pin reusable workflow calls to a reviewed commit SHA.
