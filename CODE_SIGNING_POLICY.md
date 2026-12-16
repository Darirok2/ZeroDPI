# Code Signing Policy

## Code Signing Attribution

Free code signing provided by [SignPath.io](https://signpath.io), certificate by [SignPath Foundation](https://signpath.org).

## Project Roles

* **Committers / Maintainers:** Repository owner (`Darirok2`) and authorized project maintainers with GitHub two-factor authentication (2FA) enabled.
* **Reviewers / Approvers:** All release artifacts require maintainer review and explicit approval before code signing is triggered.

## Build & Signing Integrity

All signed Windows release binaries (`ZeroDPI-Setup-*-win64.exe`, `zerodpi.exe`, `zerodpi-gui.exe`, `zerodpi-tray.exe`) are built strictly from tagged commits in the public repository `https://github.com/Darirok2/ZeroDPI` via public GitHub Actions workflows (`.github/workflows/release.yml`).

## Privacy Policy

ZeroDPI does not transfer personal data, credentials, browsing history, or telemetry to third parties. All packet processing runs locally on the user's device. Any optional strategy or profile synchronization (with `zerodpi.space` or across a user's own devices) is strictly user-initiated.

## License

This project is licensed under the MIT License — see [LICENSE](LICENSE).
