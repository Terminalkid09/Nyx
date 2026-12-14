# Nyx 2.0.0

Nyx is a local-first web security testing suite for authorized engagements.
This release ships the Electron desktop app, the Docker stack and the source
checkout.

## Scope of the production-ready claim

The production-ready claim covers every shipped component **except the WiFi AP
join path** (`MITM → WiFi AP`: SSID clone, open clone, captive portal).

- The AP traffic path is tested on a real Linux kernel in CI: NAT, DNAT to the
  loopback proxy, `SO_ORIGINAL_DST`, QUIC rejection and the gateway portal
  bypass.
- The radio path is **not field-proven**. No real WiFi adapter in AP mode, no
  hostapd start on hardware and no physical phone association have been tested.
- The AP is included as a **lab-ready** feature. Do not describe it as
  production-ready. Its limits and the live test procedure are in
  `docs/WIFI_AP_JOIN.md`.

Everything else in this release is in the production-ready scope. The 6-hour
all-component soak is a release gate and its current status is recorded in
`docs/RELEASE_CHECKLIST.md`. Do not publish this draft until every gate in that
checklist is green.

## Artifacts

- Windows: `Nyx-Setup-2.0.0.exe` (NSIS) and `Nyx 2.0.0.msi`
- Linux: `Nyx-2.0.0.AppImage` and the `.deb` package
- macOS: DMG
- Checksums: `SHA256SUMS-Windows.txt`, `SHA256SUMS-Linux.txt`,
  `SHA256SUMS-macOS.txt`

The builds are **unsigned**. Windows SmartScreen and macOS Gatekeeper may warn.
Verify the SHA256 before you run an installer. The Windows app needs UAC because
packet capture, spoofing and firewall changes need elevation.

## Upgrade and data

Install over the previous version with Nyx closed. The user data directory is
kept on uninstall and is read again on reinstall. Back up the database before a
major upgrade.
