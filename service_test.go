package suspiciouslogin_test

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	sl "github.com/spatie/laravel-suspicious-login-go"
	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/config"
	"go.laravel.com/db"
	"go.laravel.com/db/sqlite"
	"go.laravel.com/eventtest"
	"go.laravel.com/hash"
	"go.laravel.com/httpclienttest"
	"go.laravel.com/laraveltest"
	"go.laravel.com/mail"
	"go.laravel.com/mailtest"
	"go.laravel.com/model"
	"go.laravel.com/routing"
	"go.laravel.com/schema"
	"go.laravel.com/web"
)

type account struct {
	ID            int64             `json:"id"`
	Email         string            `json:"email"`
	Password      string            `json:"-"`
	RememberToken *string           `json:"-"`
	LoginAttempts []sl.LoginAttempt `json:"login_attempts,omitzero" model:"morph_many,name=user"`
}

func (account) TableName() string    { return "users" }
func (account) MorphName() string    { return "users" }
func (account) RouteKeyName() string { return "email" }
func identity(u *account) sl.User    { return sl.User{Type: "users", ID: strconv.FormatInt(u.ID, 10)} }

func (u account) AuthIdentifier() string { return strconv.FormatInt(u.ID, 10) }
func (u account) AuthPassword() string   { return u.Password }
func (u account) AuthRememberToken() string {
	if u.RememberToken == nil {
		return ""
	}
	return *u.RememberToken
}

func app(t *testing.T, changes ...func(*sl.Config)) *laraveltest.Client {
	t.Helper()
	settings := []func(*sl.Config){func(c *sl.Config) {
		c.Geolocation = sl.NullGeolocation{}
		c.Fingerprinter = sl.UserAgentFingerprinter{}
		c.Email = func(ctx context.Context, user sl.User) (string, error) {
			if user.ID == "" {
				return "", nil
			}
			u, err := model.Find[account](ctx, user.ID)
			if db.IsNotFound(err) {
				return "", nil
			}
			return u.Email, err
		}
	}}
	settings = append(settings, changes...)
	return laraveltest.New(t, laravel.Options{
		Drivers:  []db.Driver{sqlite.Driver},
		Morphs:   []any{account{}},
		Packages: []laravel.Package{sl.New(settings...)},
		Migrations: []db.Migration{
			{Name: "create_attempts", Run: sl.CreateTable},
			{Name: "create_users", Run: func(ctx context.Context) error {
				return schema.Create(ctx, "users", func(t *schema.Blueprint) {
					t.ID()
					t.String("email")
					t.String("password")
					t.String("remember_token").Nullable()
				})
			}},
		},
		Middleware: func(m *laravel.Middleware, _ *config.Config) {
			m.Web.Append(auth.Session[account]{}, sl.DeviceCookie{})
		},
		Routes: laravel.Routes{Web: func(route *routing.Router, _ *config.Config) {
			route.Post("/login", func(r *web.Request) *web.Response {
				var form struct {
					Email    string `json:"email"`
					Password string `json:"password"`
					Remember bool   `json:"remember"`
				}
				if err := r.BindInto(&form); err != nil {
					return web.Fail(err)
				}
				authenticator := sl.Authenticator[account]{Users: auth.ModelUsers[account]{}, Guard: "web"}
				if err := authenticator.Attempt(r, form.Email, form.Password, form.Remember); err != nil {
					return web.Fail(err)
				}
				return web.Text("Logged in")
			})
			route.Get("/me", func(r *web.Request) *web.Response { return web.JSON(r.User[account]()) })
			route.Get("/location", func(r *web.Request) *web.Response {
				location, err := sl.From(r).Locate(r, r.IP())
				if err != nil {
					return web.Fail(err)
				}
				return web.JSON(location)
			})
			route.Get("/manual", func(r *web.Request) *web.Response {
				a, err := sl.From(r).RecordSuccessfulLogin(r, sl.Login{User: sl.User{Type: "users", ID: "manual"}, Guard: "api", Properties: map[string]any{"tenant": "explicit"}})
				if err != nil {
					return web.Fail(err)
				}
				return web.JSON(a)
			})
		}},
	}, laraveltest.Env(map[string]string{"DATABASE_URL": "sqlite://" + filepath.ToSlash(filepath.Join(t.TempDir(), "test.sqlite"))}), laraveltest.RefreshDatabase)
}

func user(t *testing.T, c *laraveltest.Client) account {
	t.Helper()
	password, err := hash.Make(c.Context(), "password")
	if err != nil {
		t.Fatal(err)
	}
	u := account{Email: "anna@example.com", Password: password}
	if err := model.Create(c.Context(), &u); err != nil {
		t.Fatal(err)
	}
	return u
}

func latest(t *testing.T, c *laraveltest.Client) sl.LoginAttempt {
	t.Helper()
	a, err := model.Query[sl.LoginAttempt]().OrderByDesc("id").First(c.Context())
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func login(c *laraveltest.Client, u account, password, agent string) {
	c.WithHeader("User-Agent", agent).PostJSON("/login", map[string]any{"email": u.Email, "password": password}).AssertOK()
}

func TestModelRecordingUsesPrimaryKeyMorphNameAndNativeRelationships(t *testing.T) {
	c := app(t, func(c *sl.Config) { c.Preset = sl.NonePreset() })
	u := user(t, c)
	r := web.NewRequest(httptest.NewRequest("POST", "/token", nil)).WithContext(c.Context())
	attempt, err := sl.RecordSuccessfulLogin(r, &u, sl.LoginOptions{Guard: "api", Properties: map[string]any{"tenant": "one"}})
	if err != nil {
		t.Fatal(err)
	}
	if attempt.UserType != "users" || attempt.UserID != strconv.FormatInt(u.ID, 10) || attempt.Guard != "api" || attempt.Property("tenant", nil) != "one" {
		t.Fatalf("wrong model identity or metadata: %+v", attempt)
	}
	if _, err := sl.RecordFailedLogin(r, &u, u.Email, sl.LoginOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := sl.RecordFailedLogin[account](r, nil, "unknown@example.com", sl.LoginOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := model.Load(c.Context(), &u, "login_attempts"); err != nil {
		t.Fatal(err)
	}
	if len(u.LoginAttempts) != 2 {
		t.Fatalf("expected only this user's two attempts, got %+v", u.LoginAttempts)
	}
	if err := model.Load(c.Context(), attempt, "user"); err != nil {
		t.Fatal(err)
	}
	if loaded, ok := attempt.User.(*account); !ok || loaded.ID != u.ID {
		t.Fatalf("wrong loaded user: %+v", attempt.User)
	}
	for _, invalid := range []*account{nil, {Email: "unsaved@example.com"}} {
		if _, err := sl.RecordSuccessfulLogin(r, invalid, sl.LoginOptions{}); err == nil {
			t.Fatal("accepted an unsaved user")
		}
	}
	if _, err := sl.RecordFailedLogin(r, &account{}, "unsaved@example.com", sl.LoginOptions{}); err == nil {
		t.Fatal("accepted an unsaved failed-login user")
	}
}

func TestLoginHistoryScoringAndQueuedNotification(t *testing.T) {
	c := app(t)
	u := user(t, c)
	emails := mailtest.New(c)
	events := eventtest.New(c, eventtest.Only(sl.Recorded{}, sl.Detected{}, sl.Blocked{}))
	login(c, u, "password", "Browser/100.2")
	if a := latest(t, c); a.RiskScore == nil || *a.RiskScore != 0 || a.UserID != identity(&u).ID {
		t.Fatalf("first login: %+v", a)
	}
	for range 5 {
		c.PostJSON("/login", map[string]any{"email": u.Email, "password": "wrong-secret"}).AssertStatus(422)
	}
	failed := latest(t, c)
	encoded, _ := json.Marshal(failed)
	if failed.Successful || failed.RiskScore != nil || failed.Identifier == nil || strings.Contains(string(encoded), "wrong-secret") {
		t.Fatalf("failed login: %s", encoded)
	}
	c.PostJSON("/login", map[string]any{"email": u.Email, "password": "password"}).AssertStatus(429)
	c.AssertDatabaseCount("login_attempts", 6)
	c.Travel(time.Minute)
	login(c, u, "password", "OtherBrowser/2.0")
	a := latest(t, c)
	if *a.RiskScore != 55 || *a.RiskLevel != sl.Medium || len(a.Reasons.V) != 2 {
		t.Fatalf("scored: %+v", a)
	}
	emails.AssertQueued(func(m sl.SuspiciousLoginMail, email mail.QueuedEmail) bool {
		return email.HasTo(u.Email) && m.Attempt.ID == a.ID
	})
	events.AssertDispatchedTimes[sl.Recorded](7)
	events.AssertDispatchedTimes[sl.Detected](1)
	events.AssertNotDispatched[sl.Blocked]()
	login(c, u, "password", "OtherBrowser/3.1")
	if *latest(t, c).RiskScore != 30 {
		t.Fatal("browser updates should retain familiarity")
	}
}

func TestBlockingCustomResponsePersistsAndLogsOut(t *testing.T) {
	c := app(t, func(c *sl.Config) {
		c.Preset.Checks = []sl.Check{sl.SuspiciousUserAgentCheck{Score: 80}}
		c.Preset.OnMedium = []sl.Action{sl.ActionFunc(func(context.Context, *sl.Service, *sl.LoginAttempt) error {
			return errors.New("medium actions must not run")
		})}
		c.Preset.OnHigh = []sl.Action{sl.NotifyUserAction{}, sl.BlockLoginAction{Respond: func(a *sl.LoginAttempt) error {
			return web.Errorf(403, "Login %d requires verification", a.ID)
		}}}
	})
	u := user(t, c)
	emails := mailtest.New(c)
	events := eventtest.New(c, eventtest.Only(sl.Blocked{}))
	c.WithHeader("User-Agent", "curl/8.0").PostJSON("/login", map[string]any{"email": u.Email, "password": "password"}).AssertStatus(403).AssertGuest()
	a := latest(t, c)
	if !a.Blocked || !a.Successful || *a.RiskLevel != sl.High {
		t.Fatalf("blocked: %+v", a)
	}
	emails.AssertQueued[sl.SuspiciousLoginMail]()
	events.AssertDispatched(func(e sl.Blocked) bool { return e.Attempt.Blocked && e.Attempt.ID == a.ID })
	c.Get("/me").AssertOK().AssertSee("null")
}

func TestNonePresetPropertiesAndExplicitRecordingWhenDisabled(t *testing.T) {
	c := app(t, func(c *sl.Config) {
		c.Enabled = false
		c.Properties = func(*web.Request, sl.User) (map[string]any, error) {
			return map[string]any{"tenant": "callback", "device": map[string]any{"model": "phone"}}, nil
		}
		c.DeterminePreset = func(_ context.Context, a *sl.LoginAttempt) (sl.Preset, error) {
			if a.Property("tenant", nil) != "explicit" {
				return sl.Preset{}, errors.New("properties must run first")
			}
			return sl.NonePreset(), nil
		}
		c.Geolocation = sl.GeolocationFunc(func(context.Context, string) (*sl.Location, error) { return nil, errors.New("lookup must not run") })
	})
	u := user(t, c)
	login(c, u, "password", "curl/1.2")
	c.AssertDatabaseCount("login_attempts", 0)
	c.Get("/manual").AssertOK()
	a := latest(t, c)
	if a.RiskLevel != nil || a.RiskScore != nil || a.Reasons != nil || a.Property("device.model", nil) != "phone" || a.Property("missing", "fallback") != "fallback" {
		t.Fatalf("none preset: %+v", a)
	}
}

func TestStandaloneAssessmentBoundariesAndCancellation(t *testing.T) {
	c := app(t)
	s := sl.From(c.Context())
	for _, tc := range []struct {
		score int
		level sl.RiskLevel
	}{{39, sl.Low}, {40, sl.Medium}, {69, sl.Medium}, {70, sl.High}, {200, sl.High}} {
		a := sl.LoginAttempt{UserAgent: "curl/1.0"}
		p := sl.MonitorOnlyPreset()
		p.Checks = []sl.Check{sl.SuspiciousUserAgentCheck{Score: tc.score}}
		if err := s.Assess(c.Context(), &a, p); err != nil {
			t.Fatal(err)
		}
		if *a.RiskScore != min(tc.score, 100) || *a.RiskLevel != tc.level {
			t.Fatalf("score %d: %+v", tc.score, a)
		}
	}
	c.AssertDatabaseCount("login_attempts", 0)
	ctx, cancel := context.WithCancel(c.Context())
	cancel()
	if err := s.Assess(ctx, &sl.LoginAttempt{}); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestHistoryIsolationWindowsAndPruning(t *testing.T) {
	c := app(t)
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	c.TravelTo(now)
	s := sl.From(c.Context())
	for _, a := range []sl.LoginAttempt{
		{UserType: "users", UserID: "a", CountryCode: "NL", Successful: true, CreatedAt: now.Add(-time.Hour)},
		{UserType: "admins", UserID: "a", CountryCode: "US", Successful: true, CreatedAt: now.Add(-time.Minute)},
		{UserType: "users", UserID: "b", CountryCode: "US", Successful: true, CreatedAt: now.Add(-time.Minute)},
		{UserType: "users", UserID: "a", CountryCode: "US", Successful: true, Blocked: true, CreatedAt: now.Add(-time.Minute)},
		{UserType: "users", UserID: "a", CountryCode: "US", CreatedAt: now.Add(-time.Minute)},
		{UserType: "users", UserID: "a", CountryCode: "US", Successful: true, CreatedAt: now.Add(time.Minute)},
	} {
		if err := s.Store.Save(c.Context(), &a); err != nil {
			t.Fatal(err)
		}
	}
	for _, shift := range []time.Duration{0, time.Second} {
		a := sl.LoginAttempt{UserType: "users", UserID: "a", CountryCode: "BE", CreatedAt: now.Add(shift)}
		r, err := (sl.MultipleCountriesCheck{Score: 40, Minutes: 60}).Evaluate(c.Context(), s, &a)
		if err != nil || (r != nil) != (shift == 0) {
			t.Fatalf("window %s: %+v %v", shift, r, err)
		}
	}
	c.TravelTo(now.AddDate(1, 0, 0))
	deleted, err := s.Prune(c.Context())
	if err != nil || deleted != 5 {
		t.Fatalf("inclusive prune: %d %v", deleted, err)
	}
}

func TestCredentialStuffingCountsDistinctUnknownIdentifiers(t *testing.T) {
	c := app(t)
	s := sl.From(c.Context())
	now := time.Now().UTC()
	for _, id := range []string{"one", "one", "two", "three", "four"} {
		a := sl.LoginAttempt{IPAddress: "8.8.8.8", Identifier: &id, CreatedAt: now.Add(-time.Minute)}
		if err := s.Store.Save(c.Context(), &a); err != nil {
			t.Fatal(err)
		}
	}
	for _, threshold := range []int{4, 5} {
		r, err := (sl.CredentialStuffingCheck{Score: 40, Threshold: threshold, Minutes: 60}).Evaluate(c.Context(), s, &sl.LoginAttempt{IPAddress: "8.8.8.8", CreatedAt: now})
		if err != nil || (r != nil) != (threshold == 4) {
			t.Fatalf("threshold %d: %+v %v", threshold, r, err)
		}
	}
}

func TestDriversCacheAndPrivateIPs(t *testing.T) {
	c := app(t, func(c *sl.Config) {
		c.Geolocation = sl.IPInfoDriver{Token: "test-token"}
		c.Reputation = sl.AbuseIPDBDriver{Key: "test-key"}
	})
	http := httpclienttest.New(c).PreventStrayRequests().Respond("ipinfo.io/*", httpclienttest.JSON(map[string]any{"country": "BE", "city": "Antwerp", "loc": "51.2194,4.4025"})).Respond("api.abuseipdb.com/*", httpclienttest.JSON(map[string]any{"data": map[string]any{"isTor": true, "abuseConfidenceScore": 81}}))
	s := sl.From(c.Context())
	for range 2 {
		location, err := s.Locate(c.Context(), "8.8.8.8")
		if err != nil || location == nil || location.CountryCode != "BE" || !location.HasCoordinates() {
			t.Fatalf("location: %+v %v", location, err)
		}
		reputation, err := s.IPReputation(c.Context(), "8.8.8.8")
		if err != nil || !reputation.IsTor || reputation.AbuseScore == nil || *reputation.AbuseScore != 81 {
			t.Fatalf("reputation: %+v %v", reputation, err)
		}
	}
	for _, ip := range []string{"127.0.0.1", "10.0.0.1", "192.0.2.9", "2001:db8::1", "::ffff:192.168.1.1", "100.64.0.1", "invalid"} {
		if sl.PublicIP(ip) {
			t.Fatal(ip)
		}
		if location, err := s.Locate(c.Context(), ip); err != nil || location != nil {
			t.Fatalf("private: %v %v", location, err)
		}
	}
	http.AssertSentCount(2)
	http.AssertSent(func(r *httpclienttest.Request) bool { return r.HasHeader("Authorization", "Bearer test-token") })
	http.AssertSent(func(r *httpclienttest.Request) bool { return r.HasHeader("Key", "test-key") })
}

func TestCookieFingerprintIsEncryptedStableAndDistinct(t *testing.T) {
	c := app(t, func(c *sl.Config) { c.Fingerprinter = sl.CookieFingerprinter{}; c.Preset = sl.NonePreset() })
	response := c.Get("/manual").AssertOK().AssertCookiePresent(sl.DeviceCookieName)
	plain := response.Cookie(sl.DeviceCookieName)
	if !plain.HttpOnly || plain.MaxAge != 365*24*60*60 || !strings.Contains(plain.Value, "-") {
		t.Fatalf("cookie attributes: %+v", plain)
	}
	for _, header := range response.Header.Values("Set-Cookie") {
		if strings.Contains(header, plain.Value) {
			t.Fatal("device identifier leaked as a plaintext cookie")
		}
	}
	first := latest(t, c).DeviceFingerprint
	c.Get("/manual").AssertOK()
	if latest(t, c).DeviceFingerprint != first {
		t.Fatal("cookie identity changed")
	}
	d := app(t, func(c *sl.Config) { c.Fingerprinter = sl.CookieFingerprinter{}; c.Preset = sl.NonePreset() })
	d.Get("/manual").AssertOK()
	if latest(t, d).DeviceFingerprint == first {
		t.Fatal("browsers share an identity")
	}
}

type auditRecord struct {
	ID        int64                    `json:"id"`
	Attempt   db.JSON[sl.LoginAttempt] `json:"attempt"`
	CreatedAt time.Time                `json:"created_at"`
}

func (auditRecord) TableName() string { return "security_audit" }

type auditStore struct{}

func (auditStore) Save(ctx context.Context, a *sl.LoginAttempt) error {
	r := auditRecord{ID: a.ID, Attempt: db.NewJSON(*a), CreatedAt: a.CreatedAt}
	if r.ID == 0 {
		if err := model.Create(ctx, &r); err != nil {
			return err
		}
		a.ID = r.ID
		r.Attempt.V.ID = r.ID
	}
	return model.Save(ctx, &r)
}
func (auditStore) Find(ctx context.Context, id int64) (sl.LoginAttempt, error) {
	r, err := model.Find[auditRecord](ctx, id)
	return r.Attempt.V, err
}
func (auditStore) History(ctx context.Context, a *sl.LoginAttempt) ([]sl.LoginAttempt, error) {
	rows, err := model.Query[auditRecord]().WhereLe("created_at", a.CreatedAt).WhereNe("id", a.ID).Latest("created_at").OrderByDesc("id").Get(ctx)
	var history []sl.LoginAttempt
	for _, row := range rows {
		if row.Attempt.V.UserReference() == a.UserReference() {
			history = append(history, row.Attempt.V)
		}
	}
	return history, err
}
func (auditStore) Failures(ctx context.Context, a *sl.LoginAttempt, window time.Duration) ([]sl.LoginAttempt, error) {
	rows, err := model.Query[auditRecord]().WhereGe("created_at", a.CreatedAt.Add(-window)).WhereLe("created_at", a.CreatedAt).WhereNe("id", a.ID).Get(ctx)
	var failures []sl.LoginAttempt
	for _, row := range rows {
		if !row.Attempt.V.Successful && row.Attempt.V.IPAddress == a.IPAddress {
			failures = append(failures, row.Attempt.V)
		}
	}
	return failures, err
}
func (auditStore) Prune(ctx context.Context, before time.Time) (int64, error) {
	return model.Query[auditRecord]().WhereLe("created_at", before).Delete(ctx)
}

type customMail struct{ AttemptID int64 }

func (m customMail) Build(_ context.Context) mail.Message {
	return mail.Message{Subject: fmt.Sprintf("Verify login %d", m.AttemptID), Text: "Was this you?"}
}

func TestReplacementModelPresetAndMailableThroughLogin(t *testing.T) {
	c := app(t, func(c *sl.Config) {
		c.Store = auditStore{}
		c.Preset = sl.Preset{Checks: []sl.Check{sl.NewDeviceCheck{Score: 80}, sl.FailedAttemptsCheck{Score: 30, Threshold: 1, Minutes: 15}}, MediumThreshold: 40, HighThreshold: 70,
			OnHigh: []sl.Action{sl.NotifyUserAction{}, sl.BlockLoginAction{}}}
		c.Mailable = func(_ context.Context, a sl.LoginAttempt) mail.Mailable { return customMail{a.ID} }
	})
	if err := schema.Create(c.Context(), "security_audit", func(t *schema.Blueprint) {
		t.ID()
		t.JSON("attempt")
		t.Timestamp("created_at")
	}); err != nil {
		t.Fatal(err)
	}
	u := user(t, c)
	emails := mailtest.New(c)
	login(c, u, "password", "Browser/1.0")
	c.PostJSON("/login", map[string]any{"email": u.Email, "password": "wrong"}).AssertStatus(422)
	c.WithHeader("User-Agent", "Other/1.0").PostJSON("/login", map[string]any{"email": u.Email, "password": "password"}).AssertStatus(422).AssertGuest()
	s := sl.From(c.Context())
	a, err := s.Store.Find(c.Context(), 3)
	if err != nil || !a.Blocked || *a.RiskScore != 100 || len(a.Reasons.V) != 2 {
		t.Fatalf("replacement: %+v %v", a, err)
	}
	emails.AssertQueued(func(m customMail, email mail.QueuedEmail) bool { return m.AttemptID == 3 && email.HasTo(u.Email) })
	failures, err := s.Store.Failures(c.Context(), &a, time.Hour)
	if err != nil || len(failures) != 1 || failures[0].ID != 2 {
		t.Fatalf("replacement failures: %+v %v", failures, err)
	}
	c.AssertDatabaseCount("login_attempts", 0)
	c.TravelTo(a.CreatedAt.AddDate(2, 0, 0))
	if n, err := s.Prune(c.Context()); n != 3 || err != nil {
		t.Fatalf("replacement pruning: %d %v", n, err)
	}
}

func TestRememberedSessionDoesNotRecordAnotherLogin(t *testing.T) {
	c := app(t)
	u := user(t, c)
	c.PostJSON("/login", map[string]any{"email": u.Email, "password": "password", "remember": true}).AssertOK()
	c.SetCookie(laraveltest.Config().Session.Cookie, "")
	c.Get("/me").AssertOK().AssertSee(u.Email)
	c.AssertDatabaseCount("login_attempts", 1)
}

func TestTravelAndCircularTimeBoundaries(t *testing.T) {
	c := app(t)
	s := sl.From(c.Context())
	previous := time.Date(2026, 12, 1, 23, 0, 0, 0, time.UTC)
	for i := range 10 {
		a := sl.LoginAttempt{UserType: "users", UserID: "a", Successful: true, CountryCode: "BE", City: "Antwerp", Latitude: new(51.2194), Longitude: new(4.4025), CreatedAt: previous.AddDate(0, 0, -i)}
		if err := s.Store.Save(c.Context(), &a); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		hours           int
		travel, unusual bool
	}{{1, true, false}, {2, true, false}, {3, true, true}, {10, false, true}} {
		a := sl.LoginAttempt{UserType: "users", UserID: "a", CountryCode: "US", Latitude: new(40.7128), Longitude: new(-74.0060), CreatedAt: previous.Add(time.Duration(tc.hours) * time.Hour)}
		travel, err := (sl.ImpossibleTravelCheck{Score: 60, MaxSpeedKMH: 900, MinimumDistanceKM: 300}).Evaluate(c.Context(), s, &a)
		if err != nil || (travel != nil) != tc.travel {
			t.Fatalf("travel after %d hours: %+v %v", tc.hours, travel, err)
		}
		unusual, err := (sl.UnusualTimeCheck{Score: 15, MinimumLogins: 10, ToleranceHours: 2}).Evaluate(c.Context(), s, &a)
		if err != nil || (unusual != nil) != tc.unusual {
			t.Fatalf("time after %d hours: %+v %v", tc.hours, unusual, err)
		}
	}
}

func TestTorAndUnavailableDrivers(t *testing.T) {
	c := app(t)
	http := httpclienttest.New(c).PreventStrayRequests().Respond("check.torproject.org/*", httpclienttest.Text("# exit nodes\n8.8.8.8\n2001:4860:4860::8888\n"))
	for _, tc := range []struct {
		ip  string
		tor bool
	}{{"8.8.8.8", true}, {"1.1.1.1", false}, {"2001:4860:4860::8888", true}} {
		r, err := (sl.TorDriver{}).Check(c.Context(), tc.ip)
		if err != nil || r.IsTor != tc.tor {
			t.Fatalf("tor %s: %+v %v", tc.ip, r, err)
		}
	}
	http.AssertSentCount(1)
	http.Respond("ipinfo.io/*", httpclienttest.FailedConnection())
	http.Respond("api.abuseipdb.com/*", httpclienttest.Status(429))
	if l, err := (sl.IPInfoDriver{}).Locate(c.Context(), "8.8.8.8"); err != nil || l != nil {
		t.Fatalf("unavailable location: %+v %v", l, err)
	}
	if r, err := (sl.AbuseIPDBDriver{Key: "key"}).Check(c.Context(), "8.8.8.8"); err != nil || r.IsTor || r.AbuseScore != nil {
		t.Fatalf("unavailable reputation: %+v %v", r, err)
	}
}

func TestCloudflareNeverCachesRequestHeadersOrTrustsDirectRequests(t *testing.T) {
	for _, pointer := range []bool{false, true} {
		c := app(t, func(c *sl.Config) {
			driver := sl.CloudflareDriver{Trusted: func(r *web.Request) bool { return r.Header.Get("X-Test-Origin") == "verified" }}
			c.Geolocation = driver
			if pointer {
				c.Geolocation = &driver
			}
		})
		for _, country := range []string{"BE", "NL", "US"} {
			r := httptest.NewRequest("GET", "/location", nil)
			r.RemoteAddr = "8.8.8.8:12345"
			r.Header.Set("CF-IPCountry", country)
			if country != "US" {
				r.Header.Set("X-Test-Origin", "verified")
				c.Do(r).AssertOK().AssertSee(country)
			} else {
				c.Do(r).AssertOK().AssertSee("null")
			}
		}
	}
}

func TestCountryPolicyAndIPReputationBoundaries(t *testing.T) {
	check := sl.CountryCheck{Score: 100, Allowed: []string{"be", "NL"}, Blocked: []string{"BE"}}
	for _, tc := range []struct {
		country string
		flagged bool
	}{{"BE", true}, {"NL", false}, {"US", true}, {"", false}} {
		r, err := check.Evaluate(context.Background(), nil, &sl.LoginAttempt{CountryCode: tc.country})
		if err != nil || (r != nil) != tc.flagged {
			t.Fatalf("country %s: %+v %v", tc.country, r, err)
		}
	}
	for _, tc := range []struct {
		tor, allow bool
		score      *int
		flagged    bool
	}{{true, false, nil, true}, {true, true, nil, false}, {false, false, new(49), false}, {false, false, new(50), true}, {true, true, new(75), true}} {
		c := app(t, func(c *sl.Config) {
			c.ReputationTTL = 0
			c.Reputation = sl.ReputationFunc(func(context.Context, string) (sl.Reputation, error) {
				return sl.Reputation{IsTor: tc.tor, AbuseScore: tc.score}, nil
			})
		})
		r, err := (sl.IPReputationCheck{Score: 50, MinimumAbuseScore: 50, AllowTor: tc.allow}).Evaluate(c.Context(), sl.From(c.Context()), &sl.LoginAttempt{IPAddress: "8.8.8.8"})
		if err != nil || (r != nil) != tc.flagged {
			t.Fatalf("reputation %+v: %+v %v", tc, r, err)
		}
	}
}

func TestUnassessedSessionIsLoggedOutOnAssessmentError(t *testing.T) {
	c := app(t, func(c *sl.Config) {
		c.Preset.Checks = []sl.Check{sl.CheckFunc(func(context.Context, *sl.Service, *sl.LoginAttempt) (*sl.Reason, error) {
			return nil, errors.New("security service unavailable")
		})}
	})
	u := user(t, c)
	c.PostJSON("/login", map[string]any{"email": u.Email, "password": "password"}).AssertStatus(500).AssertGuest()
	c.Get("/me").AssertSee("null")
	c.AssertDatabaseCount("login_attempts", 0)
}

func TestDefaultPresetIgnoresFailedAndBlockedFamiliarity(t *testing.T) {
	c := app(t)
	s := sl.From(c.Context())
	now := time.Now().UTC()
	for _, a := range []sl.LoginAttempt{
		{UserType: "users", UserID: "a", Guard: "other", Successful: true, CountryCode: "BE", IPAddress: "1.1.1.1", DeviceFingerprint: "known", CreatedAt: now.Add(-time.Hour)},
		{UserType: "users", UserID: "a", Successful: true, Blocked: true, CountryCode: "US", IPAddress: "8.8.8.8", DeviceFingerprint: "new", CreatedAt: now.Add(-time.Minute)},
		{UserType: "users", UserID: "a", CountryCode: "US", IPAddress: "8.8.8.8", DeviceFingerprint: "new", CreatedAt: now.Add(-time.Minute)},
	} {
		if err := s.Store.Save(c.Context(), &a); err != nil {
			t.Fatal(err)
		}
	}
	a := sl.LoginAttempt{UserType: "users", UserID: "a", Guard: "web", Successful: true, CountryCode: "US", IPAddress: "8.8.8.8", DeviceFingerprint: "new", UserAgent: "Browser", CreatedAt: now}
	if err := s.Assess(c.Context(), &a); err != nil {
		t.Fatal(err)
	}
	if *a.RiskScore != 65 || *a.RiskLevel != sl.Medium || len(a.Reasons.V) != 3 {
		t.Fatalf("familiarity: %+v", a)
	}
}

func TestRegistrationReuseAndEnvironmentOverrides(t *testing.T) {
	p := sl.New(func(c *sl.Config) { c.Preset.MediumThreshold = 35 })
	first := laraveltest.New(t, laravel.Options{Packages: []laravel.Package{p}}, laraveltest.Env(map[string]string{"SUSPICIOUS_LOGIN_MEDIUM_THRESHOLD": "30", "SUSPICIOUS_LOGIN_HIGH_THRESHOLD": "75"}))
	second := laraveltest.New(t, laravel.Options{Packages: []laravel.Package{p}}, laraveltest.Env(map[string]string{"SUSPICIOUS_LOGIN_MEDIUM_THRESHOLD": "25", "SUSPICIOUS_LOGIN_HIGH_THRESHOLD": "85"}))
	a, b := sl.From(first.Context()), sl.From(second.Context())
	if a == b || a.Config.Preset.MediumThreshold != 35 || b.Config.Preset.MediumThreshold != 35 || a.Config.Preset.HighThreshold != 75 || b.Config.Preset.HighThreshold != 85 {
		t.Fatalf("registration state: %+v %+v", a.Config.Preset, b.Config.Preset)
	}
}

func ExamplePreset() {
	preset := sl.DefaultPreset()
	preset.OnHigh = []sl.Action{sl.NotifyUserAction{}, sl.BlockLoginAction{}}
	fmt.Println(preset.RiskLevel(65))
	// Output: medium
}
