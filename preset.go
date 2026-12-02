package suspiciouslogin

import (
	"context"
	"fmt"
)

// Check can consult the configured service's history or drivers.
type Check interface {
	Evaluate(context.Context, *Service, *LoginAttempt) (*Reason, error)
}

type CheckFunc func(context.Context, *Service, *LoginAttempt) (*Reason, error)

func (f CheckFunc) Evaluate(ctx context.Context, s *Service, a *LoginAttempt) (*Reason, error) {
	return f(ctx, s, a)
}

type Action interface {
	Execute(context.Context, *Service, *LoginAttempt) error
}
type ActionFunc func(context.Context, *Service, *LoginAttempt) error

func (f ActionFunc) Execute(ctx context.Context, s *Service, a *LoginAttempt) error {
	return f(ctx, s, a)
}

// Preset is selected once before lookups, and retained through persistence and actions.
// Classify can replace the threshold mapping entirely.
type Preset struct {
	SkipAssessment  bool
	Checks          []Check
	MediumThreshold int
	HighThreshold   int
	OnMedium        []Action
	OnHigh          []Action
	Classify        func(int) RiskLevel
}

func DefaultPreset() Preset {
	return Preset{
		Checks: []Check{NewDeviceCheck{25}, NewIPCheck{10}, NewCountryCheck{30},
			ImpossibleTravelCheck{Score: 60, MaxSpeedKMH: 900, MinimumDistanceKM: 300},
			FailedAttemptsCheck{Score: 30, Threshold: 5, Minutes: 15},
			CredentialStuffingCheck{Score: 40, Threshold: 5, Minutes: 60}, SuspiciousUserAgentCheck{Score: 20}},
		MediumThreshold: 40, HighThreshold: 70,
		OnMedium: []Action{NotifyUserAction{}}, OnHigh: []Action{NotifyUserAction{}},
	}
}

func MonitorOnlyPreset() Preset {
	p := DefaultPreset()
	p.OnMedium, p.OnHigh = nil, nil
	return p
}

func NonePreset() Preset { return Preset{SkipAssessment: true} }

func (p Preset) RiskLevel(score int) RiskLevel {
	if p.Classify != nil {
		return p.Classify(score)
	}
	if score >= p.HighThreshold {
		return High
	}
	if score >= p.MediumThreshold {
		return Medium
	}
	return Low
}

func (p Preset) Actions(level RiskLevel) []Action {
	switch level {
	case High:
		return p.OnHigh
	case Medium:
		return p.OnMedium
	default:
		return nil
	}
}

func (p Preset) validate() error {
	if !p.SkipAssessment && p.Classify == nil && (p.MediumThreshold < 0 || p.HighThreshold <= p.MediumThreshold || p.HighThreshold > 100) {
		return fmt.Errorf("suspiciouslogin: thresholds must satisfy 0 <= medium < high <= 100")
	}
	return nil
}
