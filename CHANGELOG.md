# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Fixed

- WAM provider-denied/unsupported enumeration returns `Unsupported` rather than
  an authentication failure. Provider failures remain errors; non-success
  diagnostics include the actual status and available provider code/message.
  Restored exact account lookup uses `FindAccountAsync` without enumeration.
- Interactive WAM uses Win32 HWND interop for both generic and selected-account
  requests, avoiding the UWP CoreWindow requirement on desktop/console threads
  (`0x80073B27`). Explicit handles use native-width little-endian `isize` bytes.
  Console defaults resolve the root owner via the official MSAL.NET helper;
  no valid parent fails explicitly, without foreground/desktop substitution.
- Device-code initiation omits `client_info=1`, which can cause Entra to reject
  `/devicecode` requests with AADSTS700052 (`ProfileInfoToken`). Device polling,
  refresh, authorization-code token exchanges and authorization URLs retain it.

### Changed

- **Breaking:** removed the `jsonwebtoken` dependency (and, transitively,
  `ring`) and the `MsalError::Jwt` variant. Endpoint ID-token header checks use
  a minimal local decoder (three segments, base64url JSON-object header,
  `alg` = `RS256`, non-empty signature); malformed headers now return
  `MsalError::InvalidToken`. Valid tokens are handled as before; no signature
  verification was performed before or after.
- WAM exposes client/provider/authority-bound account-association snapshots for
  the consumer's existing protected store. Cloned broker handles share mappings;
  exact client/complete-identity lookup supports restored cold selection.
  Enumeration returns the associated accounts and skips unassociated native
  ones; export leaves out associations from another cloud.
- WAM dispatches cooperative native cancellation and waits up to 5 seconds for
  completion before returning `OperationCancelled`, without claiming UI
  dismissal. Public silent acquisition forwards cancellation to capable
  adapters and never returns or caches a result that raced cancellation. Raw-WAM force refresh remains explicitly unsupported;
  MSALRuntime's access-token renewal API is not a raw-WAM property.
- Unentitled macOS CLI brokers implement typed signed-in account enumeration
  and complete-identity lookup; an identity reported under several environment
  aliases is listed once. Entitled-app broker-key integration and isolated
  native sign-out remain unsupported; shared-cache/device wiping is not used as
  a shortcut. A runnable Tokio
  worker/main-thread pump example documents lifecycle requirements; CI checks
  compilation and offline tests, not installed extension runtime behavior.

- All OAuth requests accept validated extra server parameters and cooperative
  cancellation. `client_session` is transmitted without claiming live server
  enforcement; claims and challenge metadata are preserved without silent retry.
- User login requests include OIDC scopes; authorization URLs and token
  exchanges request `client_info`, not device-code initiation. Refresh preserves
  trusted prior identity when realistic responses omit ID tokens or rotation.
  Account, resource tenant, environment, audience, issuer and nonce mismatches
  fail explicitly instead of silently yielding incomplete cached identities.
- Public authorization-code requests require the original PKCE verifier and
  nonce. `PkceParams` now retains the generated nonce.
- Cache keys include the complete account, tenant, environment and claims/EQP
  context. Atomic, client-bound serde snapshots support caller-owned protected
  persistence without creating secret files.
- Broker requests expose authority, force-refresh, EQP and cancellation.
  Unsupported native guarantees fail explicitly; macOS enumeration/sign-out no
  longer report false success. Native runtime behavior remains platform-specific.
- ID-token parsing documents the direct TLS/native provenance boundary, not a
  blanket public-client local-signature requirement or arbitrary-JWT validator.
- ID-token issuer checks follow the authority type: B2C (tenant-scoped issuer
  without the policy), ADFS (no `tid` or `client_info`; tenant `adfs`), CIAM
  (tenant-ID subdomain) and Entra public-cloud host aliases. `exp`/`nbf` allow
  five minutes of clock skew. Account environments use the canonical alias.
- Refresh tokens are partitioned only by extra parameters, so a claims
  challenge redeems the account's existing refresh token; access tokens remain
  partitioned by claims. Cached tokens satisfy any subset of their granted
  scopes, ignoring OIDC scopes including `email`.
- Silent broker calls honor cancellation by stopping the wait rather than
  forwarding the token to adapters that reject it. Broker authority comparison
  ignores case, aliases and trailing slashes. Tokens issued before a late
  cancellation are cached. `sign_out` no longer requires the account to match
  the current authority.

- Authority types are detected from the first path segment (`adfs`, `tfp`) or
  host suffix, not substrings. China and US Government host aliases are
  equivalent within their cloud; issuer ports must be 443; B2C accepts the
  legacy `tfp` issuer form.
- `invalid_grant` is classified as interaction required unless its suberror is
  `client_mismatch` or `protection_policy_required`.
- UI hint parameters (`login_hint`, `domain_hint`, `prompt`, ...) no longer
  partition the cache. Snapshot access-token entries carry no refresh tokens.
  `remove_account` removes every local spelling of the account in that tenant.
- Silent refreshes request the OIDC scopes. Silent calls fall back to the
  cached refresh token when the broker reports `Unsupported`; `sign_out`
  clears the local cache before calling the broker. Broker requests add the
  OIDC scopes, accept domain-name tenant authorities, and the macOS adapter
  rejects responses without `expires_in`.

- Domain-name tenant authorities (`https://login.microsoftonline.com/contoso.onmicrosoft.com`)
  resolve their tenant GUID once per application from the authority's v2.0
  OpenID configuration. Accounts, cached tokens (including imported snapshots),
  ID tokens and broker results from any other tenant are rejected. Discovery
  must succeed before the first identity check, so the first silent call needs
  network access; GUID and `common`/`organizations`/`consumers` authorities
  make no discovery request.

### Breaking

- Server `interaction_required`, `consent_required`, `login_required` and
  `invalid_grant` errors are now `MsalError::InteractionRequiredWithClaims`
  rather than `InteractionRequired`/`ServerError`; match with
  `MsalError::is_interaction_required()`. `MsalError` gained the variants
  `InteractionRequiredWithClaims`, `Unsupported`, `OperationCancelled` and
  `SlowDown`, which breaks exhaustive matches.

These request-field additions and complete-identity cache keys are source/API
changes; prefer constructors and update explicit struct literals. No main-branch
or consumer integration changes are included.

## [0.1.0] - 2026-03-30

### Added

- `PublicClientApplication` with support for:
  - Authorization code flow with PKCE
  - Device code flow with polling
  - Refresh token flow
  - Silent token acquisition (cache + broker + refresh)
  - Username/password (ROPC) flow
  - Interactive authentication via native broker
  - Broker-aware sign-out and account enumeration
- `ConfidentialClientApplication` with support for:
  - Client credentials flow (app-only)
  - Authorization code flow with client credential
  - On-behalf-of flow (OBO)
  - Refresh token flow
  - Silent token acquisition
- Native broker support via `NativeBroker` trait
  - Windows WAM broker implementation (`broker-wam` feature)
  - macOS Enterprise SSO broker via `ASAuthorizationSingleSignOnProvider`
    (`broker-macos` feature) with GCD main-thread dispatch
- In-memory token cache with 5-minute expiration buffer
- Authority resolution via OpenID Connect discovery
- Support for AAD, Azure AD B2C, ADFS, and CIAM authorities
- PKCE code challenge/verifier generation (S256)
- Proof-of-Possession (PoP) token support in broker flows
- Configuration builder with validation
- Convenience constructors for all request types (`::new()`)
- Comprehensive error types with `thiserror`
- 85 tests (unit, integration, doc-tests, Send/Sync assertions)
- CI via GitHub Actions (check, test, clippy, fmt, doc, MSRV)
- MIT license, SECURITY.md, CONTRIBUTING.md

[Unreleased]: https://github.com/tolgaki/msal-rust/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/tolgaki/msal-rust/releases/tag/v0.1.0
