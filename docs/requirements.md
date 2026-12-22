---
title: Requirements
weight: 3
---

This package requires Go 1.27+ and Laravel Go `go.laravel.com v0.5.0` or newer.

## Upgrading to v0.1.4

Custom mailables must implement `Build(ctx context.Context) mail.Message` for Laravel Go v0.5.0. Pass `ctx` when calling `SuspiciousLoginMail.Build` to customize the default message, and use `client.Context()` in direct test calls. Import `"context"` where you declare the method. The package's `Config.Mailable` factory signature is unchanged. Follow Laravel's [v0.5 upgrade guide](https://github.com/laravel/go-framework/blob/v0.5.0/docs/upgrade.md#v0-5-0) for application notifications, validation and behavior changes.

## Database

Login attempts are stored with JSON columns. Use a database supported by Laravel Go and register its native driver in your application. The integration tests use real SQLite.

The MaxMind geolocation driver includes its Go reader dependency but needs a GeoLite2 City or GeoIP2 City database file. Other drivers need no additional libraries. AbuseIPDB requires an API key.

Cookie fingerprinting needs the web cookie middleware. Session authentication needs `auth.Session[YourUser]{}` and a user type implementing `auth.Authenticatable`. Set up mail and an asynchronous queue worker if you want warning email delivered outside the request.
