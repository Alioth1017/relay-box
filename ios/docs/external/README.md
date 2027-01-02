# External Materials

Canonical English-first product and public-facing web pages for RelayBox iOS (`v3.2.2`).

- [app-store-description.md](./app-store-description.md) — App Store Connect listing copy, character-budgeted metadata, App Privacy answers, Export Compliance, and Guideline 5.4 Review Notes.
- [support-site/index.html](./support-site/index.html) — Public support landing page and FAQ (English canonical copy; bilingual live site deployed from `docs/ios/`).
- [support-site/privacy.html](./support-site/privacy.html) — Privacy Policy aligned with `PrivacyInfo.xcprivacy`, `ThisDeviceOnly` Keychain isolation, and local-only `sing-box` processing.
- [support-site/terms.html](./support-site/terms.html) — Terms of Service clarifying BYOS client-only utility scope and open-source licensing.

## Live GitHub Pages URLs (after pushing `docs/ios/` to `main`)

- Support URL: `https://alioth1017.github.io/relay-box/ios/`
- Privacy Policy URL: `https://alioth1017.github.io/relay-box/ios/privacy.html`
- Terms of Service URL: `https://alioth1017.github.io/relay-box/ios/terms.html`
- Marketing URL: `https://alioth1017.github.io/relay-box/`

## Maintenance Notes

- Keep all user-facing claims aligned with [../architecture/ARCHITECTURE.md](../architecture/ARCHITECTURE.md) and [../security/SECURITY_ARCHITECTURE.md](../security/SECURITY_ARCHITECTURE.md).
- Keep all files under `ios/docs/external/` strictly English-only (Gate 11 in `ios/scripts/verify-release-readiness.sh`).
- Do not commit personal email addresses or screenshots containing real proxy endpoints, tokens, or account identifiers.
