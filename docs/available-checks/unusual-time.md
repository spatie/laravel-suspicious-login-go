---
title: Unusual time
weight: 9
---

`UnusualTimeCheck` flags an hour at which the user never logs in. Someone who always logs in during office hours probably isn't the one logging in at 3:00.

It looks at the last 100 successful, unblocked logins, and only judges after enough history exists. No built-in preset enables this check.

## Usage

```go
suspiciouslogin.UnusualTimeCheck{Score: 15, MinimumLogins: 10, ToleranceHours: 2}
```

Time of day is a weak signal, so keep its score low.

### Customizing the check

```go
zone, err := time.LoadLocation("Europe/Brussels")
// Handle err when loading your application configuration.
check := suspiciouslogin.UnusualTimeCheck{
    Score: 15, MinimumLogins: 20, ToleranceHours: 3, Timezone: zone,
}
```

`MinimumLogins` is the history needed to judge. `ToleranceHours` is inclusive. With two hours of tolerance, 9:00 makes 7:00 through 11:00 familiar. The check knows 23:00 and 1:00 are two hours apart.

Unlike PHP's application-timezone default, Go defaults to UTC. Supply a `*time.Location` to change it. Deployments without zoneinfo can import `time/tzdata` in the host binary.
