---
title: Device fingerprints
weight: 4
---

To recognize a new device, the package stores a fingerprint with every attempt. The new-device check compares it with this user's earlier successful, unblocked logins.

By default, `CookieFingerprinter` identifies each browser using an encrypted cookie. Browsers with identical user agents get different fingerprints.

## Using a device cookie

Install `DeviceCookie{}` inside Laravel's web `EncryptCookies` middleware, as shown in installation. It creates a random UUID in `suspicious_login_device` and passes only its SHA-256 hash to recording. Without that middleware, `CookieFingerprinter` returns an error rather than silently falling back.

The cookie lasts 365 days and is renewed on requests passing through the device middleware. It is HTTP-only, uses `SameSite=Lax`, follows the session cookie's path and domain, and is secure on HTTPS or when session security is forced. Never exempt it from encryption. Configure trusted proxies correctly.

Browser updates keep the same fingerprint. Clearing cookies, private browsing and switching browsers create a new identity. This is a familiarity signal, not authentication or proof of a physical device. Someone who copies the cookie can reuse it. Without cookie persistence each request gets a new fingerprint.

## Using the user agent

For stateless APIs or routes without cookie middleware:

```go
cfg.Fingerprinter = suspiciouslogin.UserAgentFingerprinter{}
```

It hashes the user agent with version numbers removed. Browser updates don't make a device new, but identical user agents share a fingerprint. Switching fingerprinters changes existing identities, so known users may be flagged on their next login. Other history remains intact.

## Using your own fingerprints

Implement `Fingerprint(*web.Request) (string, error)` or use a function:

```go
cfg.Fingerprinter = suspiciouslogin.FingerprintFunc(func(r *web.Request) (string, error) {
    return trustedDeviceIdentifier(r), nil
})
```

`trustedDeviceIdentifier` is application-owned. Hash identifiers when appropriate and never use an access token or another secret as the stored fingerprint. Inject dependencies with struct fields or closures.
