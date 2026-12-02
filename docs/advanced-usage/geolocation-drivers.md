---
title: Geolocation drivers
weight: 2
---

Four checks need to know where a login comes from. New country, multiple countries, impossible travel, and allowed or blocked countries use a driver to turn an IP address into a country, and optionally a city and coordinates.

The default `IPInfoDriver` works without a token. It sends public IP addresses to ipinfo.io, subject to request limits. Choose a different driver in the package configuration:

| Driver | Country | Coordinates | Needs |
| --- | --- | --- | --- |
| `IPInfoDriver` | yes | yes | Optional token |
| `CloudflareDriver` | yes | With visitor location headers | Verified Cloudflare origin |
| `MaxMindDriver` | yes | yes | Local database file |
| `NullGeolocation` | no | no | Nothing |

Private and reserved IPs are never looked up. When a location is unavailable, location checks pass. Other checks still contribute.

## Caching

Locations are cached per IP for a week. Change `cfg.LocationTTL = 24 * time.Hour` to cache for one day, or set it to zero to bypass caching. Import `time` for durations.

Cache entries are shared between drivers. After switching drivers, an address may retain its old location until expiry. To refresh an address:

```go
err := cache.Forget(ctx, "suspicious-login:location:8.8.8.8")
```

Import `go.laravel.com/cache` and handle the error. Cloudflare is an exception. Its headers describe only the current request and are never cached or reused across requests.

## ipinfo

```go
cfg.Geolocation = suspiciouslogin.IPInfoDriver{Token: token}
```

The initial driver reads `IPINFO_TOKEN` from the environment. Keep tokens in deployment secrets rather than source. No token is needed within ipinfo's free limits. Requests time out after two seconds. Network errors, unsuccessful HTTP responses and invalid data leave location unknown. Request cancellation remains an error.

## Cloudflare

`CloudflareDriver` reads `CF-IPCountry`, `CF-IPCity`, `CF-IPLatitude` and `CF-IPLongitude` from the current request without external calls:

```go
cfg.Geolocation = suspiciouslogin.CloudflareDriver{Trusted: isVerifiedCloudflareRequest}
```

`isVerifiedCloudflareRequest` is your application's `func(*web.Request) bool`. It must verify that the request actually arrived through Cloudflare, for example through restricted ingress and validated proxy identity. Never return true merely because a `CF-*` header exists. Without the callback, the driver trusts nothing.

Configure Laravel's trusted proxies so `r.IP()` resolves the visitor, not the edge server. Direct requests must not be able to spoof location headers. Enable Cloudflare's "Add visitor location headers" managed transform for coordinates. The driver only resolves the current request's IP, and `XX` countries are unknown.

## MaxMind

Lookups against a local GeoLite2 City or GeoIP2 City database don't leave your server:

```go
driver, err := suspiciouslogin.OpenMaxMind("storage/app/geoip/GeoLite2-City.mmdb")
// Stop startup on err. Keep driver open while the application runs.
cfg.Geolocation = driver
```

The Go reader dependency is included. Download the database with a [MaxMind account](https://dev.maxmind.com/geoip/geolite2-free-geolocation-data), keep it current with `geoipupdate`, and close the driver at application shutdown. It is safe for concurrent lookups, but do not close it while requests are using it.

## Disabling location lookups

```go
cfg.Geolocation = suspiciouslogin.NullGeolocation{}
```

This prevents new lookups. Existing per-IP cache entries may still be returned until expiry. Bypass or clear that cache for an immediate change. Existing attempts keep their locations.

## Creating your own driver

Implement `Geolocation` or use its function adapter:

```go
cfg.Geolocation = suspiciouslogin.GeolocationFunc(func(ctx context.Context, ip string) (*suspiciouslogin.Location, error) {
    return &suspiciouslogin.Location{CountryCode: "BE", City: "Antwerp"}, nil
})
```

Replace the example result with your lookup. Return nil when unknown and propagate errors when login should fail instead. `Latitude` and `Longitude` are nullable `*float64`. Service-level caching and private-IP filtering apply to custom drivers too. Custom request-header drivers should set `LocationTTL` to zero.
