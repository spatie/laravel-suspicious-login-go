package suspiciouslogin

import (
	"context"
	"errors"
	"math"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/oschwald/geoip2-golang"
	"go.laravel.com/cache"
	"go.laravel.com/httpclient"
	"go.laravel.com/web"
)

type Geolocation interface {
	Locate(context.Context, string) (*Location, error)
}
type GeolocationFunc func(context.Context, string) (*Location, error)

func (f GeolocationFunc) Locate(ctx context.Context, ip string) (*Location, error) { return f(ctx, ip) }

type NullGeolocation struct{}

func (NullGeolocation) Locate(context.Context, string) (*Location, error) { return nil, nil }

type Reputation struct {
	IsTor      bool `json:"is_tor"`
	AbuseScore *int `json:"abuse_score"`
}
type ReputationDriver interface {
	Check(context.Context, string) (Reputation, error)
}
type ReputationFunc func(context.Context, string) (Reputation, error)

func (f ReputationFunc) Check(ctx context.Context, ip string) (Reputation, error) { return f(ctx, ip) }

type NullReputation struct{}

func (NullReputation) Check(context.Context, string) (Reputation, error) { return Reputation{}, nil }

// PublicIP excludes private, documentation, multicast and other reserved ranges.
func PublicIP(raw string) bool {
	ip, err := netip.ParseAddr(raw)
	if err != nil {
		return false
	}
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
		return false
	}
	for _, prefix := range reservedIPs {
		if prefix.Contains(ip) {
			return false
		}
	}
	return true
}

var reservedIPs = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("192.88.99.0/24"), netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("::/96"), netip.MustParsePrefix("64:ff9b:1::/48"), netip.MustParsePrefix("100::/64"),
	netip.MustParsePrefix("2001::/23"), netip.MustParsePrefix("2001:db8::/32"), netip.MustParsePrefix("2002::/16"), netip.MustParsePrefix("3fff::/20"),
}

func (s *Service) Locate(ctx context.Context, ip string) (*Location, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !PublicIP(ip) {
		return nil, nil
	}
	lookup := func(ctx context.Context) (*Location, error) { return s.Config.Geolocation.Locate(ctx, ip) }
	// Cloudflare headers describe this request, not an arbitrary IP. Never reuse them across requests.
	switch s.Config.Geolocation.(type) {
	case CloudflareDriver, *CloudflareDriver:
		return lookup(ctx)
	}
	if s.Config.LocationTTL == 0 {
		return lookup(ctx)
	}
	return cache.Remember(ctx, "suspicious-login:location:"+ip, s.Config.LocationTTL, lookup)
}
func (s *Service) IPReputation(ctx context.Context, ip string) (Reputation, error) {
	if err := ctx.Err(); err != nil {
		return Reputation{}, err
	}
	if !PublicIP(ip) {
		return Reputation{}, nil
	}
	lookup := func(ctx context.Context) (Reputation, error) { return s.Config.Reputation.Check(ctx, ip) }
	if s.Config.ReputationTTL == 0 {
		return lookup(ctx)
	}
	return cache.Remember(ctx, "suspicious-login:ip-reputation:"+ip, s.Config.ReputationTTL, lookup)
}

type IPInfoDriver struct{ Token string }

func (d IPInfoDriver) Locate(ctx context.Context, ip string) (*Location, error) {
	if !PublicIP(ip) {
		return nil, nil
	}
	client := httpclient.Timeout(2 * time.Second)
	if d.Token != "" {
		client = client.Token(d.Token)
	}
	response, err := client.Get(ctx, "https://ipinfo.io/"+url.PathEscape(ip)+"/json")
	if err != nil {
		return nil, ctx.Err()
	}
	if !response.Successful() {
		return nil, nil
	}
	data, err := response.JSON[struct {
		Country     string `json:"country"`
		City        string `json:"city"`
		Coordinates string `json:"loc"`
	}]()
	if err != nil || data.Country == "" {
		return nil, nil
	}
	coordinates := strings.Split(data.Coordinates, ",")
	location := &Location{CountryCode: data.Country, City: data.City}
	if len(coordinates) == 2 {
		location.Latitude, location.Longitude = coordinate(coordinates[0], 90), coordinate(coordinates[1], 180)
	}
	return location, nil
}

// CloudflareDriver requires an explicit origin check. Only trust headers from Cloudflare,
// and configure the host's trusted proxies so r.IP() resolves the visitor's address.
type CloudflareDriver struct{ Trusted func(*web.Request) bool }

func (d CloudflareDriver) Locate(ctx context.Context, ip string) (*Location, error) {
	r, ok := ctx.(*web.Request)
	if !ok || d.Trusted == nil || !d.Trusted(r) || r.IP() != ip || !PublicIP(ip) {
		return nil, nil
	}
	country := strings.ToUpper(r.Header.Get("CF-IPCountry"))
	if country == "" || country == "XX" {
		return nil, nil
	}
	return &Location{CountryCode: country, City: r.Header.Get("CF-IPCity"), Latitude: coordinate(r.Header.Get("CF-IPLatitude"), 90), Longitude: coordinate(r.Header.Get("CF-IPLongitude"), 180)}, nil
}
func coordinate(raw string, limit float64) *float64 {
	v, err := strconv.ParseFloat(strings.TrimSpace(raw), 64)
	if err != nil || math.IsNaN(v) || math.IsInf(v, 0) || math.Abs(v) > limit {
		return nil
	}
	return &v
}

// MaxMindDriver owns an open database. The application closes it at shutdown.
type MaxMindDriver struct{ reader *geoip2.Reader }

func OpenMaxMind(path string) (*MaxMindDriver, error) {
	reader, err := geoip2.Open(path)
	if err != nil {
		return nil, err
	}
	return &MaxMindDriver{reader}, nil
}
func (d *MaxMindDriver) Close() error { return d.reader.Close() }
func (d *MaxMindDriver) Locate(ctx context.Context, ip string) (*Location, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !PublicIP(ip) {
		return nil, nil
	}
	city, err := d.reader.City(net.ParseIP(ip))
	if err != nil {
		return nil, err
	}
	if city.Country.IsoCode == "" {
		return nil, nil
	}
	return &Location{CountryCode: city.Country.IsoCode, City: city.City.Names["en"], Latitude: &city.Location.Latitude, Longitude: &city.Location.Longitude}, nil
}

type TorDriver struct{ ExitNodeListURL string }

func (d TorDriver) Check(ctx context.Context, ip string) (Reputation, error) {
	if !PublicIP(ip) {
		return Reputation{}, nil
	}
	endpoint := d.ExitNodeListURL
	if endpoint == "" {
		endpoint = "https://check.torproject.org/torbulkexitlist"
	}
	nodes, err := cache.Remember(ctx, "suspicious-login:tor-exit-nodes:"+endpoint, time.Hour, func(ctx context.Context) (map[string]bool, error) {
		response, err := httpclient.Timeout(5*time.Second).Get(ctx, endpoint)
		if err != nil {
			return nil, ctx.Err()
		}
		if !response.Successful() {
			return nil, nil
		}
		nodes := map[string]bool{}
		for _, line := range strings.Fields(response.Text()) {
			if addr, err := netip.ParseAddr(line); err == nil {
				nodes[addr.Unmap().String()] = true
			}
		}
		return nodes, nil
	})
	return Reputation{IsTor: nodes[net.ParseIP(ip).String()]}, err
}

type AbuseIPDBDriver struct{ Key string }

func (d AbuseIPDBDriver) Check(ctx context.Context, ip string) (Reputation, error) {
	if d.Key == "" {
		return Reputation{}, errors.New("suspiciouslogin: AbuseIPDB requires a key")
	}
	if !PublicIP(ip) {
		return Reputation{}, nil
	}
	response, err := httpclient.Timeout(2*time.Second).Header("Key", d.Key).AcceptJSON().Get(ctx, "https://api.abuseipdb.com/api/v2/check?ipAddress="+url.QueryEscape(ip)+"&maxAgeInDays=90")
	if err != nil {
		return Reputation{}, ctx.Err()
	}
	if !response.Successful() {
		return Reputation{}, nil
	}
	data, err := response.JSON[struct {
		Data struct {
			IsTor bool `json:"isTor"`
			Score *int `json:"abuseConfidenceScore"`
		} `json:"data"`
	}]()
	if err != nil {
		return Reputation{}, nil
	}
	return Reputation{IsTor: data.Data.IsTor, AbuseScore: data.Data.Score}, nil
}
