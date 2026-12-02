# Changelog

## 0.1.0

Initial Go port of `spatie/laravel-suspicious-login` for Laravel Go v0.1.0.

- Eleven checks, three presets, scoring, login history and pruning
- Session authentication helpers, encrypted device cookies and manual recording
- Replaceable storage, presets, checks, actions, fingerprints, drivers and mailables
- IPInfo, Cloudflare and MaxMind location drivers, Tor and AbuseIPDB reputation drivers
- Native events, queued warning mail and configurable login blocking
- Documentation following the PHP package's page hierarchy

Go integration is explicit. There is no authentication-event discovery, PHP config publishing or Blade template publishing. Application code owns migrations and email lookup. Unusual-time checks default to UTC, and the default warning is plain text.
