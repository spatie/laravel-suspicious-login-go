// Package suspiciouslogin detects unusual logins and warns users in Laravel Go.
package suspiciouslogin

import (
	"context"
	"math"
	"strings"
	"time"

	"go.laravel.com/db"
	"go.laravel.com/model"
	"go.laravel.com/schema"
)

type RiskLevel string

const (
	Low    RiskLevel = "low"
	Medium RiskLevel = "medium"
	High   RiskLevel = "high"
)

// User identifies an account without retaining credentials or a live model.
// Type and ID together scope history, independently of the guard.
type User struct {
	Type string `json:"type"`
	ID   string `json:"id"`
}

type Reason struct {
	Check  string `json:"check"`
	Score  int    `json:"score"`
	Reason string `json:"reason"`
}

type LoginAttempt struct {
	ID                int64                    `json:"id"`
	UserType          string                   `json:"user_type"`
	UserID            string                   `json:"user_id"`
	Guard             string                   `json:"guard"`
	Identifier        *string                  `json:"identifier"`
	Successful        bool                     `json:"successful"`
	Blocked           bool                     `json:"blocked"`
	IPAddress         string                   `json:"ip_address"`
	UserAgent         string                   `json:"user_agent"`
	DeviceFingerprint string                   `json:"device_fingerprint"`
	CountryCode       string                   `json:"country_code"`
	City              string                   `json:"city"`
	Latitude          *float64                 `json:"latitude"`
	Longitude         *float64                 `json:"longitude"`
	RiskScore         *int                     `json:"risk_score"`
	RiskLevel         *RiskLevel               `json:"risk_level"`
	Reasons           *db.JSON[[]Reason]       `json:"reasons"`
	Properties        *db.JSON[map[string]any] `json:"properties"`
	CreatedAt         time.Time                `json:"created_at"`
	User              any                      `json:"user,omitzero" model:"morph_to"`
}

func (LoginAttempt) TableName() string { return "login_attempts" }

// UserReference returns the stored identity without loading the User relationship.
func (a LoginAttempt) UserReference() User { return User{Type: a.UserType, ID: a.UserID} }

func (a LoginAttempt) IsSuspicious() bool {
	return a.RiskLevel != nil && *a.RiskLevel != Low
}

func (a LoginAttempt) Trusted() bool { return a.Successful && !a.Blocked }

// Property understands dot-separated nested maps. A missing key returns fallback.
func (a LoginAttempt) Property(key string, fallback any) any {
	if a.Properties == nil {
		return fallback
	}
	var value any = a.Properties.V
	for _, part := range strings.Split(key, ".") {
		object, ok := value.(map[string]any)
		if !ok {
			return fallback
		}
		value, ok = object[part]
		if !ok {
			return fallback
		}
	}
	return value
}

func (a LoginAttempt) Location() *Location {
	if a.CountryCode == "" {
		return nil
	}
	return &Location{CountryCode: a.CountryCode, City: a.City, Latitude: a.Latitude, Longitude: a.Longitude}
}

type Location struct {
	CountryCode string   `json:"country_code"`
	City        string   `json:"city"`
	Latitude    *float64 `json:"latitude"`
	Longitude   *float64 `json:"longitude"`
}

func (l Location) HasCoordinates() bool { return l.Latitude != nil && l.Longitude != nil }

// DistanceInKilometersTo returns the great-circle distance, or NaN without coordinates.
func (l Location) DistanceInKilometersTo(other Location) float64 {
	if !l.HasCoordinates() || !other.HasCoordinates() {
		return math.NaN()
	}
	rad := math.Pi / 180
	dlat := (*other.Latitude - *l.Latitude) * rad
	dlon := (*other.Longitude - *l.Longitude) * rad
	h := math.Pow(math.Sin(dlat/2), 2) + math.Cos(*l.Latitude*rad)*math.Cos(*other.Latitude*rad)*math.Pow(math.Sin(dlon/2), 2)
	h = max(0, min(1, h))
	return 6371 * 2 * math.Atan2(math.Sqrt(h), math.Sqrt(1-h))
}

// Store is the model extension point. Every lookup, write, check and prune uses it.
// Implementations must be safe for concurrent requests and honor ctx cancellation.
type Store interface {
	Save(context.Context, *LoginAttempt) error
	Find(context.Context, int64) (LoginAttempt, error)
	History(context.Context, *LoginAttempt) ([]LoginAttempt, error)
	Failures(context.Context, *LoginAttempt, time.Duration) ([]LoginAttempt, error)
	Prune(context.Context, time.Time) (int64, error)
}

// ModelStore uses Laravel's native model and the default migration.
// Applications replacing the model supply Config.Store and their own migration.
type ModelStore struct{}

func (ModelStore) Save(ctx context.Context, a *LoginAttempt) error {
	if a.ID == 0 {
		return model.Create(ctx, a)
	}
	return model.Save(ctx, a)
}
func (ModelStore) Find(ctx context.Context, id int64) (LoginAttempt, error) {
	return model.Find[LoginAttempt](ctx, id)
}
func (ModelStore) History(ctx context.Context, a *LoginAttempt) ([]LoginAttempt, error) {
	return model.Query[LoginAttempt]().WhereEq("user_type", a.UserType).WhereEq("user_id", a.UserID).
		WhereNe("id", a.ID).WhereLe("created_at", a.CreatedAt).Latest("created_at").OrderByDesc("id").Get(ctx)
}
func (ModelStore) Failures(ctx context.Context, a *LoginAttempt, window time.Duration) ([]LoginAttempt, error) {
	return model.Query[LoginAttempt]().WhereEq("successful", false).WhereEq("ip_address", a.IPAddress).
		WhereGe("created_at", a.CreatedAt.Add(-window)).WhereLe("created_at", a.CreatedAt).WhereNe("id", a.ID).Get(ctx)
}
func (ModelStore) Prune(ctx context.Context, before time.Time) (int64, error) {
	return model.Query[LoginAttempt]().WhereLe("created_at", before).Delete(ctx)
}

// CreateTable creates the default schema. Call it from an application-owned migration.
func CreateTable(ctx context.Context) error {
	return schema.Create(ctx, "login_attempts", func(t *schema.Blueprint) {
		t.ID()
		for _, name := range []string{"user_type", "user_id", "guard", "ip_address", "device_fingerprint", "country_code", "city"} {
			t.String(name)
		}
		t.String("identifier").Nullable()
		t.Text("user_agent")
		t.Boolean("successful")
		t.Boolean("blocked")
		t.Double("latitude").Nullable()
		t.Double("longitude").Nullable()
		t.Integer("risk_score").Nullable()
		t.String("risk_level").Nullable()
		t.JSON("reasons").Nullable()
		t.JSON("properties").Nullable()
		t.Timestamp("created_at")
		t.Index("user_type", "user_id", "created_at")
		t.Index("ip_address", "successful", "created_at")
	})
}
