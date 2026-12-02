package suspiciouslogin

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"

	"go.laravel.com/config"
	"go.laravel.com/crypt"
	"go.laravel.com/web"
)

type Fingerprinter interface {
	Fingerprint(*web.Request) (string, error)
}
type FingerprintFunc func(*web.Request) (string, error)

func (f FingerprintFunc) Fingerprint(r *web.Request) (string, error) { return f(r) }

type UserAgentFingerprinter struct{}

var versions = regexp.MustCompile(`\d+([._]\d+)+`)

func (UserAgentFingerprinter) Fingerprint(r *web.Request) (string, error) {
	return fmt.Sprintf("%x", sha256.Sum256([]byte(versions.ReplaceAllString(r.UserAgent(), "")))), nil
}

type deviceKey struct{}

const DeviceCookieName = "suspicious_login_device"

type CookieFingerprinter struct{}

func (CookieFingerprinter) Fingerprint(r *web.Request) (string, error) {
	value, ok := r.Value(deviceKey{}).(string)
	if !ok {
		return "", errors.New("suspiciouslogin: CookieFingerprinter requires DeviceCookie middleware after EncryptCookies")
	}
	return value, nil
}

// DeviceCookie must run inside EncryptCookies on browser routes, never as global middleware.
// The encrypted random cookie is a familiarity signal, not an authentication credential.
type DeviceCookie struct{}

var uuid = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

func (DeviceCookie) Handle(r *web.Request, next web.Next) *web.Response {
	if _, err := crypt.From(r); err != nil {
		return web.Fail(err)
	}
	id := r.CookieValue(DeviceCookieName)
	if !uuid.MatchString(id) {
		var bytes [16]byte
		if _, err := rand.Read(bytes[:]); err != nil {
			return web.Fail(err)
		}
		bytes[6], bytes[8] = bytes[6]&0x0f|0x40, bytes[8]&0x3f|0x80
		id = fmt.Sprintf("%x-%x-%x-%x-%x", bytes[0:4], bytes[4:6], bytes[6:8], bytes[8:10], bytes[10:16])
	}
	settings := config.From(r).Session
	cookie := &http.Cookie{Name: DeviceCookieName, Value: id, Path: settings.Path, Domain: settings.Domain, MaxAge: 365 * 24 * 60 * 60, HttpOnly: true, Secure: settings.Secure == config.SecureAlways || r.IsSecure(), SameSite: http.SameSiteLaxMode}
	incoming := slices.DeleteFunc(slices.Clone(r.Cookies()), func(c *http.Cookie) bool { return c.Name == DeviceCookieName })
	r.SetCookies(append(incoming, cookie))
	r = r.WithContext(context.WithValue(r, deviceKey{}, fmt.Sprintf("%x", sha256.Sum256([]byte(id)))))
	return next(r).WithCookie(cookie)
}
