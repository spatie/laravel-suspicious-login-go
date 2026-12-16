---
title: Requirements
weight: 3
---

This package requires Go 1.27+ and Laravel Go `go.laravel.com v0.4.0` or newer.

Login attempts are stored with JSON columns. Use a database supported by Laravel Go and register its native driver in your application. The integration tests use real SQLite.

The MaxMind geolocation driver includes its Go reader dependency but needs a GeoLite2 City or GeoIP2 City database file. Other drivers need no additional libraries. AbuseIPDB requires an API key.

Cookie fingerprinting needs the web cookie middleware. Session authentication needs `auth.Session[YourUser]{}` and a user type implementing `auth.Authenticatable`. Set up mail and an asynchronous queue worker if you want warning email delivered outside the request.
