---
title: New device
weight: 2
---

`NewDeviceCheck` flags a login with a fingerprint the user has never logged in with before.

A device is recognized by its [fingerprint](/docs/laravel-suspicious-login-go/v1/advanced-usage/device-fingerprints). By default that's a hash of a browser identifier stored in an encrypted cookie. Browser updates don't make a device new, and browsers with identical user agents can be distinguished. Clearing cookies or using private browsing creates a new identity.

Only earlier successful, unblocked logins count. The first login is never flagged.

## Usage

```go
suspiciouslogin.NewDeviceCheck{Score: 25}
```

`DefaultPreset` uses 25 points. Set `Score` to change the weight.
