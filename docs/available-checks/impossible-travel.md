---
title: Impossible travel
weight: 5
---

`ImpossibleTravelCheck` compares a login with the user's previous trusted login that has coordinates. When the user would have had to travel faster than a plane, at least one of the two logins wasn't them.

Logging in from Antwerp at 9:00 and from New York at 19:00 is fine. That's about 5,900 km in ten hours. Logging in from New York at 9:30 is not.

The check needs a driver returning coordinates, such as IPInfo, MaxMind or Cloudflare with visitor location headers. Unknown coordinates pass.

## Usage

```go
suspiciouslogin.ImpossibleTravelCheck{
    Score: 60,
    MaxSpeedKMH: 900,
    MinimumDistanceKM: 300,
}
```

These are the values used by `DefaultPreset`. Sixty points is high on purpose, though the default high-risk threshold is 70, so this signal alone is medium risk.

### Customizing the speed

By default, anything faster than 900 km/h, the cruising speed of an airliner, is impossible. Set `MaxSpeedKMH: 1000` to change that.

### Ignoring short distances

IP geolocation can be off by hundreds of kilometers. A user located in Brussels one minute and Antwerp the next hasn't necessarily traveled. `MinimumDistanceKM: 300` ignores distances below 300 km. Set it explicitly when constructing the check.
