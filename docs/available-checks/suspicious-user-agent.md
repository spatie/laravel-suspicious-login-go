---
title: Suspicious user agent
weight: 10
---

`SuspiciousUserAgentCheck` flags logins that don't come from a browser a person uses. People log in with Chrome, Safari or Firefox. Scripts log in with curl, Python's requests library or a headless browser.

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
