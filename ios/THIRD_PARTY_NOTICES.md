# Third-Party Notices (RelayBox iOS)

The `ios/` client incorporates or links against the following open-source projects:

## SagerNet/sing-box (`Libbox.xcframework`)
- **Source**: https://github.com/SagerNet/sing-box (`v1.14.11`)
- **License**: GNU General Public License v3.0 or later (`GPL-3.0-or-later`)
- **Usage**: Built locally via `ios/scripts/build-libbox.sh` using `gomobile` (`github.com/sagernet/gomobile`). Excluded from Git. Linked in-process by `RelayBoxApp` and `RelayBoxPacketTunnel`.

## Hiddify Design Inspiration
- **Source**: https://github.com/hiddify/hiddify-app
- **Usage**: UI architecture and interaction patterns for the native SwiftUI theme and navigation layout.

## Apple System Frameworks
- SwiftUI, UIKit, NetworkExtension, WidgetKit, ActivityKit, AppIntents, CryptoKit, Security, Combine, OSLog, SafariServices, AVFoundation.

## Note on Monorepo Licensing
The repository root `LICENSE` (MIT) continues to govern the `relay-box` server (`app/`), scripts, documentation, and `desktop/` client. The `ios/` subdirectory is governed separately by `ios/LICENSE` (`GPL-3.0-or-later`) due to in-process linkage with `Libbox.xcframework`.
