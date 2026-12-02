package suspiciouslogin

import (
	"context"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"
)

type NewDeviceCheck struct{ Score int }

func (c NewDeviceCheck) Evaluate(ctx context.Context, s *Service, a *LoginAttempt) (*Reason, error) {
	return familiarity(ctx, s, a, "NewDeviceCheck", c.Score, "Login from a new device", func(a LoginAttempt) string { return a.DeviceFingerprint })
}

type NewIPCheck struct{ Score int }

func (c NewIPCheck) Evaluate(ctx context.Context, s *Service, a *LoginAttempt) (*Reason, error) {
	return familiarity(ctx, s, a, "NewIPCheck", c.Score, "Login from a new IP address ("+a.IPAddress+")", func(a LoginAttempt) string { return a.IPAddress })
}

type NewCountryCheck struct{ Score int }

func (c NewCountryCheck) Evaluate(ctx context.Context, s *Service, a *LoginAttempt) (*Reason, error) {
	if a.CountryCode == "" {
		return nil, nil
	}
	return familiarity(ctx, s, a, "NewCountryCheck", c.Score, "Login from a new country ("+a.CountryCode+")", func(a LoginAttempt) string { return a.CountryCode })
}
func familiarity(ctx context.Context, s *Service, a *LoginAttempt, name string, score int, reason string, field func(LoginAttempt) string) (*Reason, error) {
	history, err := s.Store.History(ctx, a)
	if err != nil {
		return nil, err
	}
	hasHistory := false
	for _, h := range history {
		if !h.Trusted() || (name == "NewCountryCheck" && h.CountryCode == "") {
			continue
		}
		hasHistory = true
		if field(h) == field(*a) {
			return nil, nil
		}
	}
	if !hasHistory {
		return nil, nil
	}
	return &Reason{name, score, reason}, nil
}

type CountryCheck struct {
	Score            int
	Allowed, Blocked []string
}

func (c CountryCheck) Evaluate(_ context.Context, _ *Service, a *LoginAttempt) (*Reason, error) {
	if a.CountryCode == "" {
		return nil, nil
	}
	contains := func(countries []string) bool {
		return slices.ContainsFunc(countries, func(country string) bool { return strings.EqualFold(country, a.CountryCode) })
	}
	if contains(c.Blocked) {
		return &Reason{"CountryCheck", c.Score, "Login from a blocked country (" + a.CountryCode + ")"}, nil
	}
	if len(c.Allowed) > 0 && !contains(c.Allowed) {
		return &Reason{"CountryCheck", c.Score, "Login from a country that is not allowed (" + a.CountryCode + ")"}, nil
	}
	return nil, nil
}

type FailedAttemptsCheck struct{ Score, Threshold, Minutes int }

func (c FailedAttemptsCheck) Evaluate(ctx context.Context, s *Service, a *LoginAttempt) (*Reason, error) {
	history, err := s.Store.History(ctx, a)
	if err != nil {
		return nil, err
	}
	count := 0
	for _, h := range history {
		if !h.Successful && !h.CreatedAt.Before(a.CreatedAt.Add(-time.Duration(c.Minutes)*time.Minute)) {
			count++
		}
	}
	if count < c.Threshold {
		return nil, nil
	}
	return &Reason{"FailedAttemptsCheck", c.Score, fmt.Sprintf("%d failed login attempts in the last %d minutes", count, c.Minutes)}, nil
}

type CredentialStuffingCheck struct{ Score, Threshold, Minutes int }

func (c CredentialStuffingCheck) Evaluate(ctx context.Context, s *Service, a *LoginAttempt) (*Reason, error) {
	if a.IPAddress == "" {
		return nil, nil
	}
	failures, err := s.Store.Failures(ctx, a, time.Duration(c.Minutes)*time.Minute)
	if err != nil {
		return nil, err
	}
	accounts := map[string]bool{}
	for _, h := range failures {
		if h.Identifier != nil {
			accounts[*h.Identifier] = true
		}
	}
	if len(accounts) < c.Threshold {
		return nil, nil
	}
	return &Reason{"CredentialStuffingCheck", c.Score, fmt.Sprintf("This IP address failed to log in to %d accounts in the last %d minutes", len(accounts), c.Minutes)}, nil
}

type MultipleCountriesCheck struct{ Score, Minutes int }

func (c MultipleCountriesCheck) Evaluate(ctx context.Context, s *Service, a *LoginAttempt) (*Reason, error) {
	if a.CountryCode == "" {
		return nil, nil
	}
	history, err := s.Store.History(ctx, a)
	if err != nil {
		return nil, err
	}
	for _, h := range history {
		if h.Trusted() && h.CountryCode != "" && h.CountryCode != a.CountryCode && !h.CreatedAt.Before(a.CreatedAt.Add(-time.Duration(c.Minutes)*time.Minute)) {
			return &Reason{"MultipleCountriesCheck", c.Score, fmt.Sprintf("Logins from multiple countries in the last %d minutes", c.Minutes)}, nil
		}
	}
	return nil, nil
}

type ImpossibleTravelCheck struct {
	Score                          int
	MaxSpeedKMH, MinimumDistanceKM float64
}

func (c ImpossibleTravelCheck) Evaluate(ctx context.Context, s *Service, a *LoginAttempt) (*Reason, error) {
	location := a.Location()
	if location == nil || !location.HasCoordinates() {
		return nil, nil
	}
	history, err := s.Store.History(ctx, a)
	if err != nil {
		return nil, err
	}
	for _, h := range history {
		previous := h.Location()
		if !h.Trusted() || previous == nil || !previous.HasCoordinates() {
			continue
		}
		distance := previous.DistanceInKilometersTo(*location)
		hours := max(math.Abs(a.CreatedAt.Sub(h.CreatedAt).Seconds()), 1) / 3600
		if distance < c.MinimumDistanceKM || distance/hours <= c.MaxSpeedKMH {
			return nil, nil
		}
		place := h.City
		if place == "" {
			place = h.CountryCode
		}
		return &Reason{"ImpossibleTravelCheck", c.Score, fmt.Sprintf("Impossible travel: %.0f km from the previous login (%s) in %.0f minutes", distance, place, hours*60)}, nil
	}
	return nil, nil
}

// Timezone defaults to UTC. Supply the application's timezone explicitly if different.
type UnusualTimeCheck struct {
	Score, MinimumLogins, ToleranceHours int
	Timezone                             *time.Location
}

func (c UnusualTimeCheck) Evaluate(ctx context.Context, s *Service, a *LoginAttempt) (*Reason, error) {
	history, err := s.Store.History(ctx, a)
	if err != nil {
		return nil, err
	}
	zone := c.Timezone
	if zone == nil {
		zone = time.UTC
	}
	hour := a.CreatedAt.In(zone).Hour()
	count, familiar := 0, false
	for _, h := range history {
		if !h.Trusted() {
			continue
		}
		count++
		difference := int(math.Abs(float64(h.CreatedAt.In(zone).Hour() - hour)))
		if min(difference, 24-difference) <= c.ToleranceHours {
			familiar = true
		}
		if count == 100 {
			break
		}
	}
	if count < c.MinimumLogins || familiar {
		return nil, nil
	}
	return &Reason{"UnusualTimeCheck", c.Score, fmt.Sprintf("Login at an unusual time (%d:00)", hour)}, nil
}

// A nil Patterns slice uses the shipped automated-client patterns. An empty slice disables them.
type SuspiciousUserAgentCheck struct {
	Score    int
	Patterns []string
}

func (c SuspiciousUserAgentCheck) Evaluate(_ context.Context, _ *Service, a *LoginAttempt) (*Reason, error) {
	agent := strings.ToLower(strings.TrimSpace(a.UserAgent))
	if agent == "" {
		return &Reason{"SuspiciousUserAgentCheck", c.Score, "Login without a user agent"}, nil
	}
	patterns := c.Patterns
	if patterns == nil {
		patterns = []string{"curl", "wget", "python-requests", "python-urllib", "go-http-client", "java/", "okhttp", "libwww-perl", "scrapy", "headlesschrome", "phantomjs", "selenium", "puppeteer", "playwright"}
	}
	for _, pattern := range patterns {
		if strings.Contains(agent, strings.ToLower(pattern)) {
			return &Reason{"SuspiciousUserAgentCheck", c.Score, "Login from an automated client (" + pattern + ")"}, nil
		}
	}
	return nil, nil
}

type IPReputationCheck struct {
	Score, MinimumAbuseScore int
	AllowTor                 bool
}

func (c IPReputationCheck) Evaluate(ctx context.Context, s *Service, a *LoginAttempt) (*Reason, error) {
	if a.IPAddress == "" {
		return nil, nil
	}
	reputation, err := s.IPReputation(ctx, a.IPAddress)
	if err != nil {
		return nil, err
	}
	if reputation.IsTor && !c.AllowTor {
		return &Reason{"IPReputationCheck", c.Score, "Login from a Tor exit node"}, nil
	}
	if reputation.AbuseScore != nil && *reputation.AbuseScore >= c.MinimumAbuseScore {
		return &Reason{"IPReputationCheck", c.Score, fmt.Sprintf("Login from an IP address reported for abuse (score %d)", *reputation.AbuseScore)}, nil
	}
	return nil, nil
}
