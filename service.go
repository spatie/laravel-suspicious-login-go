package suspiciouslogin

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/date"
	"go.laravel.com/db"
	"go.laravel.com/event"
	"go.laravel.com/mail"
	"go.laravel.com/web"
)

// Config callbacks run after typed environment defaults. Treat the final config as immutable.
type Config struct {
	Enabled                    bool
	Preset                     Preset
	DeterminePreset            func(context.Context, *LoginAttempt) (Preset, error)
	Properties                 func(*web.Request, User) (map[string]any, error)
	Store                      Store
	Fingerprinter              Fingerprinter
	Geolocation                Geolocation
	Reputation                 ReputationDriver
	LocationTTL, ReputationTTL time.Duration
	PruneAfterDays             int
	// Email resolves the current account address. Return empty for missing users or addresses.
	Email                          func(context.Context, User) (string, error)
	Mailable                       func(context.Context, LoginAttempt) mail.Mailable
	Mailer, QueueConnection, Queue string
}

type Package struct{ configure []func(*Config) }

func New(configure ...func(*Config)) *Package { return &Package{configure: configure} }

func (p *Package) Register(app *laravel.Registrar) error {
	env := app.Env()
	preset := DefaultPreset()
	preset.MediumThreshold = env.Int("SUSPICIOUS_LOGIN_MEDIUM_THRESHOLD", 40)
	preset.HighThreshold = env.Int("SUSPICIOUS_LOGIN_HIGH_THRESHOLD", 70)
	cfg := Config{
		Enabled: env.Bool("SUSPICIOUS_LOGIN_ENABLED", true), Preset: preset,
		Store: ModelStore{}, Fingerprinter: CookieFingerprinter{},
		Geolocation: IPInfoDriver{Token: env.String("IPINFO_TOKEN", "")}, Reputation: NullReputation{},
		LocationTTL:    time.Duration(env.Int("SUSPICIOUS_LOGIN_LOCATION_TTL", 604800)) * time.Second,
		ReputationTTL:  time.Duration(env.Int("SUSPICIOUS_LOGIN_REPUTATION_TTL", 86400)) * time.Second,
		PruneAfterDays: env.Int("SUSPICIOUS_LOGIN_PRUNE_AFTER_DAYS", 365),
		Mailer:         env.String("SUSPICIOUS_LOGIN_MAILER", ""), QueueConnection: env.String("SUSPICIOUS_LOGIN_QUEUE_CONNECTION", ""), Queue: env.String("SUSPICIOUS_LOGIN_QUEUE", ""),
		Mailable: func(ctx context.Context, a LoginAttempt) mail.Mailable {
			return SuspiciousLoginMail{Attempt: a, AppName: app.Config().App.Name}
		},
	}
	for _, change := range p.configure {
		change(&cfg)
	}
	if err := cfg.Preset.validate(); err != nil {
		return err
	}
	if cfg.Store == nil || cfg.Fingerprinter == nil || cfg.Geolocation == nil || cfg.Reputation == nil || cfg.Mailable == nil {
		return errors.New("suspiciouslogin: store, fingerprinter, geolocation, reputation and mailable are required")
	}
	if cfg.PruneAfterDays < 0 || cfg.LocationTTL < 0 || cfg.ReputationTTL < 0 {
		return errors.New("suspiciouslogin: retention and cache lifetimes must not be negative")
	}
	app.Services(&Service{Config: cfg, Store: cfg.Store})
	return nil
}

type Service struct {
	Config Config
	Store  Store
}

func From(ctx context.Context) *Service { return laravel.ServicesOf[*Service](ctx) }

// Recorded is dispatched after persistence and, for successful logins, assessment.
type Recorded struct{ Attempt LoginAttempt }
type Detected struct{ Attempt LoginAttempt }
type Blocked struct{ Attempt LoginAttempt }

// These security events run in the caller's transaction, as PHP's synchronous events do.
func (Recorded) AtDispatch() bool { return true }
func (Detected) AtDispatch() bool { return true }
func (Blocked) AtDispatch() bool  { return true }

type Login struct {
	User       User
	Guard      string
	Properties map[string]any
}

func (s *Service) newAttempt(r *web.Request, input Login, successful bool) (*LoginAttempt, error) {
	if err := r.Err(); err != nil {
		return nil, err
	}
	fingerprint, err := s.Config.Fingerprinter.Fingerprint(r)
	if err != nil {
		return nil, err
	}
	properties := map[string]any{}
	if s.Config.Properties != nil {
		resolved, err := s.Config.Properties(r, input.User)
		if err != nil {
			return nil, err
		}
		maps.Copy(properties, resolved)
	}
	maps.Copy(properties, input.Properties)
	if len(properties) == 0 {
		properties = nil
	}
	a := &LoginAttempt{UserType: input.User.Type, UserID: input.User.ID, Guard: input.Guard, Successful: successful,
		IPAddress: r.IP(), UserAgent: r.UserAgent(), DeviceFingerprint: fingerprint, CreatedAt: date.Now(r)}
	if properties != nil {
		a.Properties = new(db.NewJSON(properties))
	}
	return a, nil
}

func (s *Service) RecordSuccessfulLogin(r *web.Request, input Login) (*LoginAttempt, error) {
	a, err := s.newAttempt(r, input, true)
	if err != nil {
		return nil, err
	}
	preset, err := s.preset(r, a)
	if err != nil {
		return nil, err
	}
	if !preset.SkipAssessment {
		location, err := s.Locate(r, a.IPAddress)
		if err != nil {
			return nil, err
		}
		if location != nil {
			a.CountryCode, a.City, a.Latitude, a.Longitude = location.CountryCode, location.City, location.Latitude, location.Longitude
		}
	}
	if err := s.Assess(r, a, preset); err != nil {
		return nil, err
	}
	if err := s.Store.Save(r, a); err != nil {
		return nil, err
	}
	if err := event.Dispatch(r, Recorded{*a}); err != nil {
		return a, err
	}
	if !a.IsSuspicious() {
		return a, nil
	}
	if err := event.Dispatch(r, Detected{*a}); err != nil {
		return a, err
	}
	for _, action := range preset.Actions(*a.RiskLevel) {
		if err := action.Execute(r, s, a); err != nil {
			return a, err
		}
	}
	return a, nil
}

func (s *Service) RecordFailedLogin(r *web.Request, input Login, identifier string) (*LoginAttempt, error) {
	a, err := s.newAttempt(r, input, false)
	if err != nil {
		return nil, err
	}
	a.Identifier = &identifier
	if err := s.Store.Save(r, a); err != nil {
		return nil, err
	}
	return a, event.Dispatch(r, Recorded{*a})
}

func (s *Service) preset(ctx context.Context, a *LoginAttempt) (Preset, error) {
	p := s.Config.Preset
	var err error
	if s.Config.DeterminePreset != nil {
		p, err = s.Config.DeterminePreset(ctx, a)
	}
	if err != nil {
		return p, err
	}
	return p, p.validate()
}

// Assess fills score, level and reasons without saving, events, lookups or actions.
// Omit the optional preset to use the same resolver as successful recording.
func (s *Service) Assess(ctx context.Context, a *LoginAttempt, selected ...Preset) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	var p Preset
	var err error
	if len(selected) > 1 {
		return errors.New("suspiciouslogin: Assess takes at most one preset")
	}
	if len(selected) == 1 {
		p = selected[0]
		err = p.validate()
	} else {
		p, err = s.preset(ctx, a)
	}
	if err != nil {
		return err
	}
	if p.SkipAssessment {
		a.RiskScore, a.RiskLevel, a.Reasons = nil, nil, nil
		return nil
	}
	if a.CreatedAt.IsZero() {
		a.CreatedAt = date.Now(ctx)
	}
	score := 0
	reasons := []Reason{}
	for _, check := range p.Checks {
		if err := ctx.Err(); err != nil {
			return err
		}
		reason, err := check.Evaluate(ctx, s, a)
		if err != nil {
			return err
		}
		if reason == nil {
			continue
		}
		if reason.Score < 0 {
			return fmt.Errorf("suspiciouslogin: %s returned a negative score", reason.Check)
		}
		score += min(reason.Score, 100-score)
		reasons = append(reasons, *reason)
	}
	level := p.RiskLevel(score)
	if level != Low && level != Medium && level != High {
		return fmt.Errorf("suspiciouslogin: invalid risk level %q", level)
	}
	a.RiskScore, a.RiskLevel, a.Reasons = &score, &level, new(db.NewJSON(reasons))
	return nil
}

func (s *Service) Prune(ctx context.Context) (int64, error) {
	return s.Store.Prune(ctx, date.Now(ctx).AddDate(0, 0, -s.Config.PruneAfterDays))
}
