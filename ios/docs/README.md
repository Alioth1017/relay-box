# Project Documentation

This directory holds the canonical, English-first documentation for RelayBox iOS. Every document here is maintained directly alongside the codebase with no duplicated legacy stubs.

## Reading Order

### Developers & Contributors
1. [Architecture Overview](./architecture/ARCHITECTURE.md) — system targets, data flow, runtime coordination, routing semantics, and key source files.
2. [Build & Signing Guide](./architecture/BUILD_AND_SIGNING.md) — prerequisites, `Libbox.xcframework` compilation, `.xcconfig` signing externalization, and CLI verification.

### Security Reviewers & Release Maintainers
1. [Security Architecture](./security/SECURITY_ARCHITECTURE.md) — threat model, Keychain isolation, XPC minimization, log redaction, and extension boundaries.
2. [Release Security Checklist](./security/RELEASE_CHECKLIST.md) — actionable pre-archive and pre-publish verification steps.

### Product & Public Pages
1. [External Materials Index](./external/README.md) — App Store copy and static support, privacy, and terms pages.

## Documentation Standards

- **English-first**: All repository documentation (`README.md` and `docs/**`) is written in English. Multi-language support applies to the app's runtime `.lproj` localization bundles under `RelayBoxApp/Resources/`.
- **Single source of truth**: Update the canonical file directly rather than adding parallel notes or redirect stubs.
- **Code-verified accuracy**: Every architectural claim, command, and security invariant should match the current repository state and automated checks in `scripts/verify-release-readiness.sh`.
- **Zero private metadata**: Never include real Team IDs, personal emails, local filesystem paths, credentials, or real proxy endpoints in documentation.
