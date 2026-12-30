package service

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/setting"
	"github.com/shopspring/decimal"
	"golang.org/x/sync/singleflight"
)

type PancakeExchangeSettings struct {
	Enabled            bool              `json:"enabled"`
	Environment        string            `json:"environment"`
	Source             string            `json:"source"`
	Overrides          map[string]string `json:"overrides"`
	TaxIncluded        bool              `json:"tax_included"`
	FallbackEmail      string            `json:"fallback_email,omitempty"`
	FallbackEmailUseID bool              `json:"fallback_email_use_id,omitempty"`
}

var pancakeCurrencies = []string{"CNY", "USD", "EUR", "GBP", "HKD", "JPY"}
var pancakeDecimal = regexp.MustCompile(`^[0-9]{1,16}(\.[0-9]{1,16})?$`)

func PancakeNumber(raw string) (decimal.Decimal, error) {
	if !pancakeDecimal.MatchString(raw) {
		return decimal.Zero, fmt.Errorf("invalid decimal")
	}
	n, err := decimal.NewFromString(raw)
	if err != nil || !n.IsPositive() {
		return decimal.Zero, fmt.Errorf("invalid amount")
	}
	return n, nil
}

func (s *PancakeExchangeSettings) Validate() error {
	if s.Environment == "" {
		s.Environment = "prod"
	}
	if s.Source == "" {
		s.Source = "frankfurter"
	}
	s.FallbackEmail = strings.TrimSpace(s.FallbackEmail)
	if s.FallbackEmail == "" {
		s.FallbackEmailUseID = false
	} else if len(s.FallbackEmail) > 64 || strings.Count(s.FallbackEmail, "@") != 1 || common.Validate.Var(s.FallbackEmail, "email") != nil {
		return common.NewMessage("Invalid email address")
	}
	// The pinned SDK cannot send taxIncluded. Never advertise an unverified gross price.
	if s.TaxIncluded || (s.Environment != "prod" && s.Environment != "test") || (s.Source != "frankfurter" && s.Source != "wise") {
		return fmt.Errorf("invalid Pancake settings")
	}
	for currency, raw := range s.Overrides {
		if _, err := PancakeNumber(raw); err != nil || currency == "CNY" || !slices.Contains(pancakeCurrencies, currency) {
			return fmt.Errorf("invalid rate override")
		}
	}
	return nil
}

func PancakeSettings() (PancakeExchangeSettings, error) {
	common.OptionMapRWMutex.RLock()
	raw := common.OptionMap["WaffoPancakeExchange"]
	common.OptionMapRWMutex.RUnlock()
	var s PancakeExchangeSettings
	if raw != "" {
		if err := common.UnmarshalJsonStr(raw, &s); err != nil {
			return s, err
		}
	}
	err := s.Validate()
	return s, err
}

// Only the active wallet product's currency list is shared. Rates, quotes and
// confirmations are still computed for each request.
type pancakeCurrencyList struct {
	key        string
	currencies []string
	expires    time.Time
}

var walletCurrencies atomic.Pointer[pancakeCurrencyList]
var walletCurrencyRequests singleflight.Group

func (s PancakeExchangeSettings) WalletCurrencies(ctx context.Context, checkout bool) ([]string, error) {
	common.OptionMapRWMutex.RLock()
	storeID, productID := setting.WaffoPancakeStoreID, setting.WaffoPancakeProductID
	merchant, secret := setting.WaffoPancakeMerchantID, setting.WaffoPancakePrivateKey
	common.OptionMapRWMutex.RUnlock()
	key := fmt.Sprintf("%s:%s:%s:%s:%x", s.Environment, merchant, storeID, productID, sha256.Sum256([]byte(secret)))
	load := func(ctx context.Context) (*pancakeCurrencyList, error) {
		currencies, err := pancakeProductCurrencies(ctx, merchant, secret, storeID, productID)
		if err != nil {
			return nil, err
		}
		return &pancakeCurrencyList{key: key, currencies: currencies, expires: time.Now().Add(time.Minute)}, nil
	}
	if checkout {
		// A checkout never waits for a preview or trusts its currency list.
		current, err := load(ctx)
		walletCurrencyRequests.Forget(key)
		if err != nil {
			// A new empty snapshot also invalidates in-flight writes on a cold cache.
			walletCurrencies.Store(&pancakeCurrencyList{})
			return nil, err
		}
		walletCurrencies.Store(current)
		return slices.Clone(current.currencies), nil
	}
	cached := walletCurrencies.Load()
	if cached != nil && cached.key == key && time.Now().Before(cached.expires) {
		return slices.Clone(cached.currencies), nil
	}
	flight := walletCurrencyRequests.DoChan(key, func() (any, error) {
		cached := walletCurrencies.Load()
		if cached != nil && cached.key == key && time.Now().Before(cached.expires) {
			return cached, nil
		}
		// The upstream timeout bounds the shared request even if its first viewer leaves.
		current, err := load(context.WithoutCancel(ctx))
		if err == nil {
			walletCurrencies.CompareAndSwap(cached, current)
		}
		return current, err
	})
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case result := <-flight:
		if result.Err != nil {
			return nil, result.Err
		}
		return slices.Clone(result.Val.(*pancakeCurrencyList).currencies), nil
	}
}

// PancakeProductCurrencies is a live lookup for an explicitly selected product.
func PancakeProductCurrencies(ctx context.Context, storeID, productID string) ([]string, error) {
	common.OptionMapRWMutex.RLock()
	merchant, secret := setting.WaffoPancakeMerchantID, setting.WaffoPancakePrivateKey
	common.OptionMapRWMutex.RUnlock()
	return pancakeProductCurrencies(ctx, merchant, secret, storeID, productID)
}

func pancakeProductCurrencies(ctx context.Context, merchant, secret, storeID, productID string) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	catalog, err := ListWaffoPancakeCatalog(ctx, merchant, secret)
	if err != nil {
		return nil, fmt.Errorf("Pancake catalog unavailable")
	}
	for _, store := range catalog.Stores {
		if store.ID != storeID {
			continue
		}
		for _, product := range store.OnetimeProducts {
			if product.ID == productID && len(product.Currencies) > 0 {
				return product.Currencies, nil
			}
		}
	}
	return nil, fmt.Errorf("no supported product currencies")
}

type PancakeRate struct {
	CNY       decimal.Decimal `json:"cny"`
	Source    string          `json:"source"`
	Date      string          `json:"date,omitempty"`
	FetchedAt int64           `json:"fetched_at,omitempty"`
	Cached    bool            `json:"cached,omitempty"`
}

func fetchPancakeRate(ctx context.Context, source, currency, token string, now time.Time) (PancakeRate, error) {
	var result PancakeRate
	if !slices.Contains(pancakeCurrencies, currency) || currency == "CNY" {
		return result, fmt.Errorf("unsupported currency")
	}
	url := "https://api.frankfurter.dev/v2/rate/" + currency + "/CNY"
	if source == "wise" {
		if token == "" {
			return result, fmt.Errorf("Wise is not configured")
		}
		url = "https://api.wise.com/2026Q4/rates?source=" + currency + "&target=CNY"
	}
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return result, err
	}
	if source == "wise" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	client := http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		return result, fmt.Errorf("exchange rate unavailable")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return result, fmt.Errorf("exchange rate HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 65537))
	if err != nil || len(data) > 65536 {
		return result, fmt.Errorf("invalid rate response")
	}
	var base, quote, date string
	var value decimal.Decimal
	var published time.Time
	if source == "wise" {
		var rows []struct {
			Source, Target, Time string
			Rate                 decimal.Decimal
		}
		if common.Unmarshal(data, &rows) != nil || len(rows) != 1 {
			return result, fmt.Errorf("invalid Wise rate")
		}
		base, quote, date, value = rows[0].Source, rows[0].Target, rows[0].Time, rows[0].Rate
		published, err = time.Parse(time.RFC3339, date)
		if err != nil {
			published, err = time.Parse("2006-01-02T15:04:05", date)
		}
	} else {
		var row struct {
			Base, Quote, Date string
			Rate              decimal.Decimal
		}
		if common.Unmarshal(data, &row) != nil {
			return result, fmt.Errorf("invalid Frankfurter rate")
		}
		base, quote, date, value = row.Base, row.Quote, row.Date, row.Rate
		published, err = time.Parse(time.DateOnly, date)
	}
	// Frankfurter publishes a calendar date, not a midnight timestamp.
	comparison := now
	if source == "frankfurter" {
		comparison = now.UTC().Truncate(24 * time.Hour)
	}
	if err != nil || published.After(now.Add(time.Minute)) || comparison.Sub(published) > 24*time.Hour || !value.IsPositive() || value.Exponent() < -16 || value.Exponent() > 16 || value.NumDigits() > 32 {
		return result, fmt.Errorf("invalid or stale exchange rate")
	}
	if base == "CNY" && quote == currency {
		value = decimal.NewFromInt(1).DivRound(value, 16)
	} else if base != currency || quote != "CNY" {
		return result, fmt.Errorf("currency mismatch")
	}
	if _, err := PancakeNumber(value.String()); err != nil {
		return result, err
	}
	return PancakeRate{CNY: value, Source: source, Date: date, FetchedAt: now.Unix()}, nil
}

type pancakeRateCache struct {
	sync.Mutex
	rate    PancakeRate
	retryAt time.Time
}

// One lock per source and pair keeps a stalled provider from blocking other currencies.
var pancakeRates sync.Map

func (s PancakeExchangeSettings) Rate(ctx context.Context, currency string, now time.Time) (PancakeRate, error) {
	if currency == "CNY" {
		return PancakeRate{CNY: decimal.NewFromInt(1), Source: "CNY"}, nil
	}
	if !slices.Contains(pancakeCurrencies, currency) {
		return PancakeRate{}, fmt.Errorf("unsupported currency")
	}
	if raw, ok := s.Overrides[currency]; ok {
		n, err := PancakeNumber(raw)
		return PancakeRate{CNY: n, Source: "manual"}, err
	}
	common.OptionMapRWMutex.RLock()
	token := common.OptionMap["WaffoPancakeWiseToken"]
	common.OptionMapRWMutex.RUnlock()
	sources := []string{"frankfurter", "wise"}
	if s.Source == "wise" {
		slices.Reverse(sources)
	}
	var cached PancakeRate
	for _, source := range sources {
		ttl := 6 * time.Hour
		if source == "wise" {
			if token == "" {
				continue
			}
			ttl = 15 * time.Minute
		}
		v, _ := pancakeRates.LoadOrStore(source+currency, &pancakeRateCache{})
		entry := v.(*pancakeRateCache)
		entry.Lock()
		if !now.Before(entry.retryAt) && (entry.rate.FetchedAt == 0 || now.Sub(time.Unix(entry.rate.FetchedAt, 0)) >= ttl) {
			rate, err := fetchPancakeRate(ctx, source, currency, token, now)
			if err == nil {
				entry.rate = rate
			} else if ctx.Err() == nil {
				entry.retryAt = now.Add(time.Minute)
			}
		}
		rate := entry.rate
		entry.Unlock()
		if ctx.Err() != nil {
			return PancakeRate{}, ctx.Err()
		}
		age := now.Sub(time.Unix(rate.FetchedAt, 0))
		if rate.FetchedAt == 0 || age >= 24*time.Hour {
			continue
		}
		if age < ttl {
			return rate, nil
		}
		if rate.FetchedAt > cached.FetchedAt {
			cached = rate
		}
	}
	if cached.FetchedAt != 0 {
		cached.Cached = true
		return cached, nil
	}
	return PancakeRate{}, fmt.Errorf("no current rate")
}
