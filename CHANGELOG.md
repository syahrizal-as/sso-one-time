# Changelog

All notable changes to `syahrizaldev/sso-one-time` will be documented in this file.

## [v1.1.1] - 2026-12-11
### Added
- `SsoToken::assertNotReplayed()` helper (cache-backed, fail-closed) to enforce single-use `jti` consumption.
- Configurable `sso.known_apps` (defaults to `array_keys(config('sso.targets', []))`) and optional `$knownApps` parameter in `SsoToken::verify()`.
- GitHub Actions CI matrix (PHP 8.2–8.4 × Laravel 10–12).
- `SECURITY.md`, MIT `LICENSE`, `CHANGELOG.md`, and app verification example in `README.md`.

### Changed
- Removed hardcoded internal app IDs from `SsoToken`.
- Updated `README.md` VCS URL to public HTTPS (`https://github.com/syahrizal-as/sso-one-time.git`).
- Updated `composer.json` description and license (`MIT`).

## [v1.1.0] - 2026-12-11
### Added
- `php artisan sso:secret` command (`--show`, `--force`) to generate `SSO_SHARED_SECRET`.

## [v1.0.0] - 2026-12-11
### Added
- Initial public release under `syahrizaldev/sso-one-time` (`SsoToken`, `SsoServiceProvider`, `InvalidSsoToken`).
