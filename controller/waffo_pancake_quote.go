package controller

import (
	"context"
	"fmt"
	"math"
	"net/netip"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/model"
	"github.com/QuantumNous/new-api/service"
	"github.com/QuantumNous/new-api/setting"
	"github.com/QuantumNous/new-api/setting/operation_setting"
	"github.com/gin-gonic/gin"
	"github.com/shopspring/decimal"
)

// Only explicitly configured peers that overwrite CF-IPCountry can suggest a country.
func pancakeCountry(c *gin.Context) string {
	peer, err := netip.ParseAddrPort(c.Request.RemoteAddr)
	if err != nil {
		return ""
	}
	country := strings.ToUpper(c.GetHeader("CF-IPCountry"))
	if len(country) != 2 || strings.Trim(country, "ABCDEFGHIJKLMNOPQRSTUVWXYZ") != "" {
		return ""
	}
	for raw := range strings.SplitSeq(os.Getenv("WAFFO_PANCAKE_CF_PROXIES"), ",") {
		prefix, err := netip.ParsePrefix(strings.TrimSpace(raw))
		if err == nil && prefix.Contains(peer.Addr().Unmap()) {
			return country
		}
	}
	return ""
}

func pancakeQuote(req WaffoPancakePayRequest, group string, cfg service.PancakeExchangeSettings, rate service.PancakeRate) (*model.PancakeQuote, error) {
	invalid := common.NewMessage("Invalid top-up amount")
	ratio := common.GetTopupGroupRatio(group)
	if ratio == 0 {
		ratio = 1
	}
	for _, v := range []float64{ratio, setting.WaffoPancakeUnitPrice, common.QuotaPerUnit} {
		if v <= 0 || math.IsNaN(v) || math.IsInf(v, 0) {
			return nil, invalid
		}
	}
	perUnit := decimal.NewFromFloat(common.QuotaPerUnit)
	unit := decimal.NewFromFloat(setting.WaffoPancakeUnitPrice)
	groupPrice := decimal.NewFromFloat(ratio)
	input := decimal.NewFromInt(req.Amount)
	r := rate.CNY
	if cfg.Enabled {
		var err error
		input, err = service.PancakeNumber(req.Value)
		if err != nil || !r.IsPositive() || req.Amount != 0 || (req.Direction != "target" && req.Direction != "pay") {
			return nil, invalid
		}
	} else {
		if req.Direction != "" || req.Currency != "" || req.Value != "" || req.Confirmation != "" {
			return nil, common.NewMessage("Payment quote changed. Please confirm again.")
		}
		req.Direction, req.Currency = "target", "USD"
		r = decimal.NewFromInt(1)
		rate.Source = "legacy"
	}
	tokens := operation_setting.GetQuotaDisplayType() == operation_setting.QuotaDisplayTypeTokens
	minimum := decimal.NewFromInt(int64(setting.WaffoPancakeMinTopUp))
	if !input.IsPositive() || input.GreaterThan(decimal.NewFromInt(common.MaxWalletQuota)) {
		return nil, invalid
	}
	digits := int32(2)
	if req.Currency == "JPY" {
		digits = 0
	}
	price := unit.Mul(groupPrice)
	key := input
	if req.Direction == "pay" {
		if !input.Equal(input.Truncate(digits)) {
			return nil, invalid
		}
		key = input.Mul(r).DivRound(price, 20)
		if tokens {
			key = key.Mul(perUnit)
		}
	}
	if key.LessThan(minimum) {
		return nil, common.NewMessage("Top-up amount cannot be less than {{min}}", map[string]any{"min": setting.WaffoPancakeMinTopUp})
	}
	discount := decimal.NewFromInt(1)
	if key.IsInteger() && key.LessThanOrEqual(decimal.NewFromInt(int64(math.MaxInt))) {
		if d := operation_setting.GetPaymentSetting().AmountDiscount[int(key.IntPart())]; d > 0 && !math.IsInf(d, 0) {
			discount = decimal.NewFromFloat(d)
		}
	}
	if req.Direction == "pay" {
		// An exact-amount promotion can give the same price as a different face value.
		for amount, d := range operation_setting.GetPaymentSetting().AmountDiscount {
			if amount <= 0 || d <= 0 || d == 1 || math.IsInf(d, 0) || math.IsNaN(d) {
				continue
			}
			n := decimal.NewFromInt(int64(amount)).Mul(price).Mul(decimal.NewFromFloat(d))
			denom := r
			if tokens {
				denom = denom.Mul(perUnit)
			}
			if n.GreaterThan(input.Sub(decimal.New(1, -digits)).Mul(denom)) && n.LessThanOrEqual(input.Mul(denom)) {
				return nil, common.NewMessage("Choose a credit amount to apply the top-up discount.")
			}
		}
		if !discount.Equal(decimal.NewFromInt(1)) {
			return nil, common.NewMessage("Choose a credit amount to apply the top-up discount.")
		}
	}
	price = price.Mul(discount)
	money := input
	if req.Direction == "target" {
		denom := r
		if tokens {
			denom = denom.Mul(perUnit)
		}
		whole, rem := input.Mul(price).QuoRem(denom, digits)
		money = whole
		if rem.IsPositive() {
			money = money.Add(decimal.New(1, -digits))
		}
	}
	cny := money.Mul(r)
	quotaValue := cny.Mul(perUnit).DivRound(price, 24)
	if !cfg.Enabled {
		var err error
		money, err = decimal.NewFromString(formatWaffoPancakeAmount(getWaffoPancakePayMoney(req.Amount, group)))
		if err != nil {
			return nil, invalid
		}
		quotaValue = decimal.NewFromInt(normalizeWaffoPancakeTopUpAmount(req.Amount)).Mul(perUnit)
	}
	if !money.IsPositive() || money.GreaterThan(decimal.NewFromInt(common.MaxWalletQuota)) {
		return nil, invalid
	}
	quota, err := validateCreditedQuota(quotaValue)
	if err != nil {
		return nil, err
	}
	q := &model.PancakeQuote{
		Version: 1, Exchange: cfg.Enabled, Environment: cfg.Environment, StoreID: setting.WaffoPancakeStoreID, ProductID: setting.WaffoPancakeProductID,
		Input: input.String(), Direction: req.Direction, Currency: req.Currency, Price: money.StringFixed(digits),
		Rate: r.String(), Source: rate.Source, RateDate: rate.Date, FetchedAt: rate.FetchedAt, Cached: rate.Cached,
		UnitPrice: unit.String(), GroupRatio: groupPrice.String(), Discount: discount.String(), TaxIncluded: cfg.TaxIncluded,
		Quota: quota, QuotaPerUnit: perUnit.String(), Credit: decimal.NewFromInt(int64(quota)).DivRound(perUnit, 16).String(),
	}
	if cfg.Enabled {
		q.CNY = cny.String()
	}
	return q, nil
}

func userPancakeQuote(ctx context.Context, id int, req WaffoPancakePayRequest, cfg service.PancakeExchangeSettings) (*model.PancakeQuote, string, error) {
	group, err := model.GetUserGroup(id, true)
	if err != nil {
		return nil, "", common.NewMessage("Failed to get the user group")
	}
	var rate service.PancakeRate
	if cfg.Enabled {
		cc, err := service.PancakeProductCurrencies(ctx, setting.WaffoPancakeStoreID, setting.WaffoPancakeProductID)
		if err != nil || !slices.Contains(cc, req.Currency) {
			return nil, "", common.NewMessage("This currency is unavailable for the selected product.")
		}
		rate, err = cfg.Rate(ctx, req.Currency, time.Now())
		if err != nil {
			return nil, "", common.NewMessage("Exchange rate unavailable. Choose another currency.")
		}
	}
	q, err := pancakeQuote(req, group, cfg, rate)
	if err != nil {
		return nil, "", err
	}
	if err := model.ValidateTopUpQuotaCapacity(id, q.Quota); err != nil {
		return nil, "", err
	}
	if !cfg.Enabled {
		return q, "", nil
	}
	// Replicas can fetch the same rate at different times without changing the agreed terms.
	terms := *q
	terms.FetchedAt = 0
	data, err := common.Marshal(terms)
	if err != nil {
		return nil, "", err
	}
	return q, common.GenerateHMAC(fmt.Sprintf("pancake-quote:%d:%s", id, data)), nil
}
