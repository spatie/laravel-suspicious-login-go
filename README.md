# Detect unusual logins and warn your users in Laravel Go

[![Latest version](https://img.shields.io/github/v/release/spatie/laravel-suspicious-login-go?style=flat-square)](https://github.com/spatie/laravel-suspicious-login-go/releases)
[![Tests](https://img.shields.io/github/actions/workflow/status/spatie/laravel-suspicious-login-go/ci.yml?branch=main&style=flat-square)](https://github.com/spatie/laravel-suspicious-login-go/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/spatie/laravel-suspicious-login-go.svg)](https://pkg.go.dev/github.com/spatie/laravel-suspicious-login-go)

Imagine someone logs in to your account from the other side of the world. If you're travelling, that might be perfectly normal. But if you're sitting at home in Antwerp, it's suspicious. Someone might have gotten hold of your credentials.

We've built this package to notify users about suspicious logins and let you decide what happens next. It checks the device, IP address, location and login history to give each successful login a risk score. Depending on that score, it can email the user, block the login or run your own actions.

## Support us

[<img src="https://spatie.be/github-ad-image/laravel-suspicious-login-go.jpg" alt="Support Spatie's open source work" width="419px" />](https://spatie.be/github-ad-click/laravel-suspicious-login-go)

We invest a lot of resources into creating [best in class open source packages](https://spatie.be/open-source). You can support us by [buying one of our paid products](https://spatie.be/open-source/support-us).

We highly appreciate you sending us a postcard from your hometown, mentioning which of our package(s) you are using. You'll find our address on [our contact page](https://spatie.be/about-us). We publish all received postcards on [our virtual postcard wall](https://spatie.be/open-source/postcards).

## Installation

Requires Go 1.27 or newer and Laravel Go `go.laravel.com v0.7.0` or newer.

```sh
go get github.com/spatie/laravel-suspicious-login-go@v0.1.5
```

Install the package explicitly in `bootstrap/app.go`:

```go
import (
    "github.com/spatie/laravel-suspicious-login-go"
    laravel "go.laravel.com"
)

func Options() laravel.Options {
    return laravel.Options{
        Packages: []laravel.Package{ suspiciouslogin.New() },
    }
}
```

Register an application-owned migration using `suspiciouslogin.CreateTable`, add `suspiciouslogin.DeviceCookie{}` after the web cookie middleware, and configure the email resolver. See [installation and setup](https://spatie.be/docs/laravel-suspicious-login-go/v1/installation-setup) for the complete wiring.

## Usage

```go
preset := suspiciouslogin.DefaultPreset()
preset.OnHigh = []suspiciouslogin.Action{
    suspiciouslogin.NotifyUserAction{},
    suspiciouslogin.BlockLoginAction{},
}
```

Set `cfg.Preset = preset` in a callback passed to `New`. Checks, actions, presets, storage, fingerprinting, geolocation, reputation and mailables are replaceable.

Laravel Go's authentication events do not record this package's login history automatically. Use the package's `Authenticator[User].Attempt` or `.Login` in your session login handler instead of `auth.Attempt` or `auth.Login`. Your user type must implement `auth.Authenticatable` with value-receiver methods `AuthIdentifier() string`, `AuthPassword() string` and `AuthRememberToken() string`. Keep the identifier text unchanged when upgrading so existing sessions still match. For token flows, record the login explicitly before issuing a token. Do not combine the helper and manual recording for the same login.

Pass your saved user model directly when recording a token login:

```go
attempt, err := suspiciouslogin.RecordSuccessfulLogin(r, user, suspiciouslogin.LoginOptions{Guard: "api"})
if err != nil {
    return web.Fail(err)
}
return web.JSON(map[string]any{"requires_verification": attempt.IsSuspicious()})
```

This snippet belongs in a Laravel Go handler, with `go.laravel.com/web` imported and `user` pointing to your saved model after credential validation. Issue credentials only after recording succeeds and your application's verification policy allows it. Identity comes from the model's primary key and morph name. See [working with login attempts](https://spatie.be/docs/laravel-suspicious-login-go/v1/basic-usage/working-with-login-attempts) to add login history to your user model.

The default preset notifies medium and high risk logins but never blocks. Location lookups send public IP addresses to ipinfo.io by default. Set `cfg.Geolocation = suspiciouslogin.NullGeolocation{}` to disable new lookups.

See the [documentation](https://spatie.be/docs/laravel-suspicious-login-go/v1/introduction).

## Testing

```sh
go test -race ./...
```

## Changelog

Please see [CHANGELOG](CHANGELOG.md) for more information on what has changed recently.

## Contributing

Please see [CONTRIBUTING](CONTRIBUTING.md) for details. Coding agents should read [AGENTS.md](AGENTS.md) and load the relevant skills in `.agents/skills/`.

## Security Vulnerabilities

Please review [our security policy](SECURITY.md) on how to report security vulnerabilities.

## Credits

- [Freek Van der Herten](https://github.com/freekmurze)
- [All Contributors](https://github.com/spatie/laravel-suspicious-login-go/graphs/contributors)

## License

The MIT License (MIT). Please see [License File](LICENSE.md) for more information.
