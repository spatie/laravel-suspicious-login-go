---
title: Suspicious user agent
weight: 10
---

`SuspiciousUserAgentCheck` flags logins without a user agent or with one belonging to a script or headless browser. People use Chrome, Safari or Firefox. Scripts use curl, Python requests or headless browsers.

The shipped patterns are `curl`, `wget`, `python-requests`, `python-urllib`, `go-http-client`, `java/`, `okhttp`, `libwww-perl`, `scrapy`, `headlesschrome`, `phantomjs`, `selenium`, `puppeteer` and `playwright`. Matching is case-insensitive.

A careful attacker sends a real browser's user agent, so this only catches the lazy ones. That's why its score is low.

## Usage

```go
suspiciouslogin.SuspiciousUserAgentCheck{Score: 20}
```

`DefaultPreset` uses 20 points.

### Changing the list

If your native client uses okhttp, supply a list that doesn't include it:

```go
suspiciouslogin.SuspiciousUserAgentCheck{
    Score: 20, Patterns: []string{"curl", "wget", "python-requests", "headlesschrome"},
}
```

Nil `Patterns` uses the shipped list. An empty, non-nil slice disables pattern matches. A missing or blank user agent is still flagged.
