package controller

import (
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/model"
	"github.com/QuantumNous/new-api/service"
	"github.com/QuantumNous/new-api/setting"
	"github.com/QuantumNous/new-api/setting/operation_setting"
	"github.com/QuantumNous/new-api/setting/system_setting"
	"github.com/gin-gonic/gin"
	"github.com/shopspring/decimal"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type pancakeTestTransport func(*http.Request) (*http.Response, error)

func (f pancakeTestTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestPancakeCountry(t *testing.T) {
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest(http.MethodPost, "/", nil)
	c.Request.RemoteAddr = "192.0.2.1:1234"
	c.Request.Header.Set("CF-IPCountry", "hk")
	t.Setenv("WAFFO_PANCAKE_CF_PROXIES", "")
	assert.Empty(t, pancakeCountry(c))
	t.Setenv("WAFFO_PANCAKE_CF_PROXIES", "198.51.100.0/24")
	c.Request.Header.Set("X-Forwarded-For", "198.51.100.1")
	assert.Empty(t, pancakeCountry(c))
	c.Request.RemoteAddr = "198.51.100.1:1234"
	assert.Equal(t, "HK", pancakeCountry(c))
	c.Request.Header.Set("CF-IPCountry", "T1")
	assert.Empty(t, pancakeCountry(c))
}

func TestPancakeSettingsAndCatalog(t *testing.T) {
	previous := common.OptionMap
	oldReturn := setting.WaffoPancakeReturnURL
	t.Cleanup(func() { common.OptionMap = previous; setting.WaffoPancakeReturnURL = oldReturn })
	common.OptionMap = map[string]string{}
	body := `{"data":{"stores":[]}}`
	setupPancakeCheckout(t, func(req *http.Request) (*http.Response, error) {
		assert.Equal(t, "/v1/graphql", req.URL.Path)
		query, err := io.ReadAll(req.Body)
		require.NoError(t, err)
		assert.Contains(t, string(query), "prices")
		assert.NotContains(t, string(query), "mutation")
		return pancakeTestResponse(200, body), nil
	})
	db := setupModelListControllerTestDB(t)
	require.NoError(t, db.AutoMigrate(&model.Option{}))
	s, err := service.PancakeSettings()
	require.NoError(t, err)
	assert.False(t, s.Enabled)
	assert.False(t, s.TaxIncluded)
	assert.Equal(t, "frankfurter", s.Source)
	store, product := setting.WaffoPancakeStoreID, setting.WaffoPancakeProductID
	save := func(token string) error {
		return service.SaveWaffoPancakeConfig(t.Context(), setting.WaffoPancakeMerchantID, "", "", store, product, &s, token)
	}
	s.Enabled = true
	s.Source = "wise"
	s.Overrides = map[string]string{"USD": "7.2"}
	require.NoError(t, save("wise-fixture"))
	s.Source = "frankfurter"
	require.NoError(t, save(""))
	assert.Equal(t, "wise-fixture", common.OptionMap["WaffoPancakeWiseToken"])
	s.TaxIncluded = true
	require.Error(t, save("replacement"))
	s, err = service.PancakeSettings()
	require.NoError(t, err)
	assert.True(t, s.Enabled)
	assert.False(t, s.TaxIncluded)
	assert.Equal(t, "7.2", s.Overrides["USD"])
	assert.Equal(t, "wise-fixture", common.OptionMap["WaffoPancakeWiseToken"])
	recorder := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(recorder)
	ctx.Request = httptest.NewRequest(http.MethodGet, "/api/option/", nil)
	GetOptions(ctx)
	assert.NotContains(t, recorder.Body.String(), "wise-fixture")
	assert.NotContains(t, recorder.Body.String(), "WaffoPancakeWiseToken")
	assert.Contains(t, recorder.Body.String(), "WaffoPancakeExchange")
	saveFallback := func(email string) string {
		rec := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(rec)
		body := fmt.Sprintf(`{"merchant_id":%q,"store_id":%q,"product_id":%q,"exchange":{"enabled":false,"fallback_email":%q,"fallback_email_use_id":true}}`,
			setting.WaffoPancakeMerchantID, store, product, email)
		c.Request = httptest.NewRequest(http.MethodPost, "/api/option/waffo-pancake/save", strings.NewReader(body))
		SaveWaffoPancake(c)
		return rec.Body.String()
	}
	assert.Contains(t, saveFallback("  orders@example.com "), `"message":"success"`)
	for _, invalid := range []string{"not-an-email", "Admin <orders@example.com>", strings.Repeat("a", 53) + "@example.com"} {
		assert.Contains(t, saveFallback(invalid), `"message_key":"Invalid email address"`)
	}
	saved, err := service.PancakeSettings()
	require.NoError(t, err)
	assert.Equal(t, "orders@example.com", saved.FallbackEmail)
	assert.True(t, saved.FallbackEmailUseID)
	assert.Contains(t, saveFallback(""), `"message":"success"`)
	saved, err = service.PancakeSettings()
	require.NoError(t, err)
	assert.Empty(t, saved.FallbackEmail)
	assert.False(t, saved.FallbackEmailUseID)
	_, err = s.WalletCurrencies(t.Context(), false)
	require.Error(t, err)
	body = fmt.Sprintf(`{"data":{"stores":[{"id":%q,"status":"active","onetimeProducts":[{"id":%q,"status":"active","prices":[{"currency":"CNY"},{"currency":"JPY"},{"currency":"GBP"},{"currency":"HKD"},{"currency":"USD"},{"currency":"EUR"},{"currency":"XXX"}]}]}]}}`, store, product)
	currencies, err := s.WalletCurrencies(t.Context(), false)
	require.NoError(t, err)
	assert.Equal(t, []string{"CNY", "EUR", "GBP", "HKD", "JPY", "USD"}, currencies)
	setting.WaffoPancakeProductID = "changed"
	_, err = s.WalletCurrencies(t.Context(), false)
	require.Error(t, err)
	setting.WaffoPancakeProductID, setting.WaffoPancakeStoreID = product, "changed"
	_, err = s.WalletCurrencies(t.Context(), false)
	require.Error(t, err)
	setting.WaffoPancakeStoreID = store
	body = strings.ReplaceAll(body, "active", "archived")
	_, err = service.PancakeProductCurrencies(t.Context(), store, product)
	require.Error(t, err, "explicit catalog lookups must not use a cached preview")
	s.Environment = "test"
	_, err = s.WalletCurrencies(t.Context(), false)
	require.Error(t, err, "a test merchant cannot reuse a production preview")
	s.Environment = "prod"
	privateKey := setting.WaffoPancakePrivateKey
	setting.WaffoPancakePrivateKey, _ = newEpayRSAKeyPairForTest(t)
	_, err = s.WalletCurrencies(t.Context(), false)
	require.Error(t, err, "rotating the key must invalidate the preview")
	setting.WaffoPancakePrivateKey = privateKey
	_, err = s.WalletCurrencies(t.Context(), true)
	require.Error(t, err)
	body = `{"errors":[{"message":"catalog unavailable"}]}`
	_, err = s.WalletCurrencies(t.Context(), false)
	require.Error(t, err)
}

const pancakeTestProduct = "PROD_1234567890123456789012"

func TestPancakeQuotePrecision(t *testing.T) {
	price, minTop, per := setting.WaffoPancakeUnitPrice, setting.WaffoPancakeMinTopUp, common.QuotaPerUnit
	discounts := operation_setting.GetPaymentSetting().AmountDiscount
	groups := common.TopupGroupRatio2JSONString()
	unit := operation_setting.GetGeneralSetting().QuotaDisplayType
	t.Cleanup(func() {
		setting.WaffoPancakeUnitPrice, setting.WaffoPancakeMinTopUp, common.QuotaPerUnit = price, minTop, per
		operation_setting.GetPaymentSetting().AmountDiscount = discounts
		operation_setting.GetGeneralSetting().QuotaDisplayType = unit
		require.NoError(t, common.UpdateTopupGroupRatioByJSONString(groups))
	})
	setting.WaffoPancakeUnitPrice, setting.WaffoPancakeMinTopUp, common.QuotaPerUnit = 1, 1, 500000
	operation_setting.GetGeneralSetting().QuotaDisplayType = operation_setting.QuotaDisplayTypeUSD
	operation_setting.GetPaymentSetting().AmountDiscount = map[int]float64{100: 0.9}
	require.NoError(t, common.UpdateTopupGroupRatioByJSONString(`{"default":1,"vip":1.2}`))
	cfg := service.PancakeExchangeSettings{Enabled: true}
	for _, tc := range []struct {
		currency, direction, input, rate, group, price string
		quota                                          int
	}{
		{"USD", "target", "8", "7.2", "default", "1.12", 4032000},
		{"USD", "pay", "1.39", "7.2", "default", "1.39", 5004000},
		{"JPY", "target", "10", "0.047", "default", "213", 5005500},
		{"JPY", "target", "9.40", "0.047", "default", "200", 4700000},
		{"CNY", "pay", "10", "1", "default", "10.00", 5000000},
		{"CNY", "target", "100", "1", "vip", "108.00", 50000000},
	} {
		q, err := pancakeQuote(WaffoPancakePayRequest{Direction: tc.direction, Currency: tc.currency, Value: tc.input}, tc.group, cfg, service.PancakeRate{CNY: decimal.RequireFromString(tc.rate)})
		require.NoError(t, err)
		assert.Equal(t, tc.price, q.Price)
		assert.Equal(t, tc.quota, q.Quota)
	}
	for _, raw := range []string{"0", "-5", "NaN", "Inf", "1.001", "1e20", "0.99", "999999999999999"} {
		_, err := pancakeQuote(WaffoPancakePayRequest{Direction: "pay", Currency: "CNY", Value: raw}, "default", cfg, service.PancakeRate{CNY: decimal.NewFromInt(1)})
		require.Error(t, err, raw)
	}
}

func TestPancakeWalletCheckout(t *testing.T) {
	db := setupModelListControllerTestDB(t)
	require.NoError(t, db.AutoMigrate(&model.TopUp{}, &model.Log{}))
	user := model.User{Id: 9876, Username: "test", Group: "default", Status: common.UserStatusEnabled}
	require.NoError(t, db.Create(&user).Error)
	confirmPaymentComplianceForTest(t)
	previous := common.OptionMap
	per, price := common.QuotaPerUnit, setting.WaffoPancakeUnitPrice
	originalDisplay := operation_setting.GetGeneralSetting().QuotaDisplayType
	t.Cleanup(func() {
		common.OptionMap = previous
		common.QuotaPerUnit, setting.WaffoPancakeUnitPrice = per, price
		operation_setting.GetGeneralSetting().QuotaDisplayType = originalDisplay
	})
	common.QuotaPerUnit, setting.WaffoPancakeUnitPrice = 500000, 1
	operation_setting.GetGeneralSetting().QuotaDisplayType = operation_setting.QuotaDisplayTypeUSD
	common.OptionMap = map[string]string{"WaffoPancakeExchange": `{"enabled":true,"environment":"prod"}`}
	expires := time.Now().Add(25 * time.Minute).UTC().Truncate(time.Second)
	var calls, catalogCalls int
	var reject, timeout, multi, lookupFailed bool
	var lookup string
	var beforeReply func()
	setupPancakeCheckout(t, func(req *http.Request) (*http.Response, error) {
		switch req.URL.Path {
		case "/v1/graphql":
			query, err := io.ReadAll(req.Body)
			require.NoError(t, err)
			if strings.Contains(string(query), "snapshotAmountDetails") {
				if lookupFailed {
					return nil, context.DeadlineExceeded
				}
				return pancakeTestResponse(200, lookup), nil
			}
			catalogCalls++
			prices := `{"currency":"CNY"}`
			if multi {
				prices += `,{"currency":"USD"}`
			}
			return pancakeTestResponse(200, fmt.Sprintf(`{"data":{"stores":[{"id":%q,"status":"active","onetimeProducts":[{"id":%q,"status":"active","prices":[%s]}]}]}}`, setting.WaffoPancakeStoreID, pancakeTestProduct, prices)), nil
		case "/v1/actions/auth/issue-session-token":
			return pancakeTestResponse(200, `{"data":{"token":"fixture"}}`), nil
		case "/v1/actions/checkout/create-session":
			calls++
			if beforeReply != nil {
				beforeReply()
			}
			if reject {
				return pancakeTestResponse(400, `{"errors":[{"message":"rejected"}]}`), nil
			}
			if timeout {
				return nil, context.DeadlineExceeded
			}
			var p struct {
				Currency, ProductID string
				ExpiresInSeconds    int
				PriceSnapshot       struct{ Amount string }
			}
			if err := common.DecodeJson(req.Body, &p); err != nil {
				return nil, err
			}
			if multi {
				assert.Equal(t, "USD", p.Currency)
				assert.Equal(t, "1.39", p.PriceSnapshot.Amount)
			} else {
				assert.Equal(t, "CNY", p.Currency)
				assert.Equal(t, "10.01", p.PriceSnapshot.Amount)
			}
			assert.Equal(t, pancakeTestProduct, p.ProductID)
			assert.Equal(t, 1800, p.ExpiresInSeconds)
			return pancakeTestResponse(200, fmt.Sprintf(`{"data":{"sessionId":"session","checkoutUrl":"https://checkout.invalid","expiresAt":%q}}`, expires.Format(time.RFC3339))), nil
		}
		return nil, fmt.Errorf("unexpected path %s", req.URL.Path)
	})
	invoke := func(req WaffoPancakePayRequest, action gin.HandlerFunc) string {
		buf, err := common.Marshal(req)
		require.NoError(t, err)
		rec := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(rec)
		c.Request = httptest.NewRequest(http.MethodPost, "/", strings.NewReader(string(buf)))
		c.Set("id", user.Id)
		action(c)
		return rec.Body.String()
	}
	req := WaffoPancakePayRequest{Direction: "pay", Value: "10.01", Currency: "CNY"}
	var preview struct {
		Data struct {
			Confirmation string
			Quote        model.PancakeQuote
		}
	}
	require.Contains(t, invoke(WaffoPancakePayRequest{Direction: "currencies"}, RequestWaffoPancakeAmount), `["CNY"]`)
	otherAmount := req
	otherAmount.Value = "12.34"
	require.Contains(t, invoke(otherAmount, RequestWaffoPancakeAmount), `"price":"12.34"`)
	body := invoke(req, RequestWaffoPancakeAmount)
	require.NoError(t, common.UnmarshalJsonStr(body, &preview))
	require.NotEmpty(t, preview.Data.Confirmation, body)
	assert.Equal(t, "10.01", preview.Data.Quote.Price)
	assert.Equal(t, 1, catalogCalls, "changing the amount must reuse the wallet currency list")
	assert.Contains(t, invoke(req, RequestWaffoPancakePay), "Payment quote changed")
	assert.Equal(t, 2, catalogCalls, "checkout must revalidate the current product")
	req.Confirmation = preview.Data.Confirmation
	setting.WaffoPancakeUnitPrice = 2
	assert.Contains(t, invoke(req, RequestWaffoPancakePay), "Payment quote changed")
	setting.WaffoPancakeUnitPrice = 1
	assert.Zero(t, calls)
	require.Contains(t, invoke(req, RequestWaffoPancakePay), "checkout.invalid")
	assert.Equal(t, 1, calls)
	assert.Equal(t, 4, catalogCalls, "every checkout attempt must use a live catalog")
	var order model.TopUp
	require.NoError(t, db.First(&order).Error)
	require.NotNil(t, order.Pancake)
	assert.Equal(t, preview.Data.Quote, *order.Pancake)
	assert.Equal(t, 5005000, order.Pancake.Quota)
	assert.Equal(t, expires.Unix(), order.ExpiresAt)
	assert.Equal(t, "session", order.PancakeSession)
	for _, tc := range []struct {
		id      int
		admin   bool
		visible bool
	}{{user.Id, false, true}, {123, false, false}, {123, true, true}} {
		rec := httptest.NewRecorder()
		ctx, _ := gin.CreateTestContext(rec)
		ctx.Set("id", tc.id)
		ctx.Request = httptest.NewRequest(http.MethodGet, "/api/user/topup/self", nil)
		if tc.admin {
			GetAllTopUps(ctx)
		} else {
			GetUserTopUps(ctx)
		}
		assert.Equal(t, tc.visible, strings.Contains(rec.Body.String(), order.TradeNo))
		assert.NotContains(t, rec.Body.String(), "pancake_session")
	}
	view := order
	presentPancakeOrders([]*model.TopUp{&view}, false, order.ExpiresAt-1)
	assert.Equal(t, common.TopUpStatusPending, view.Status)
	presentPancakeOrders([]*model.TopUp{&view}, false, order.ExpiresAt)
	assert.Equal(t, common.TopUpStatusExpired, view.Status)
	// The notification reaches us five minutes after expiry, with a signed on-time payment.
	cutoff := time.Now().UTC().Add(-5 * time.Minute).Truncate(time.Second)
	require.NoError(t, db.Model(&order).Updates(map[string]any{"create_time": cutoff.Unix() - 1800, "expires_at": cutoff.Unix()}).Error)
	event := service.WaffoPancakeWebhookEvent{EventType: "order.completed", Mode: "prod", StoreID: setting.WaffoPancakeStoreID, Data: service.WaffoPancakeWebhookData{
		OrderID: "ORD_1", OrderMerchantExternalID: order.TradeNo, OrderStatus: "completed", PaymentID: "PAY_1", PaymentStatus: "succeeded",
		PaymentTimestamp: cutoff.Add(-time.Second).Format(time.RFC3339), MerchantProvidedBuyerIdentity: service.WaffoPancakeBuyerIdentityFromUserID(user.Id),
		Currency: "CNY", Subtotal: "10.01", TaxAmount: "1.00", Total: "11.01", ChargedAmount: "11.01"}}
	for _, tc := range []struct {
		reason string
		mutate func(*service.WaffoPancakeWebhookEvent)
	}{
		{"", func(e *service.WaffoPancakeWebhookEvent) { e.StoreID = "other" }},
		{"", func(e *service.WaffoPancakeWebhookEvent) { e.Mode = "test" }},
		{"", func(e *service.WaffoPancakeWebhookEvent) { e.Data.MerchantProvidedBuyerIdentity = "other" }},
		{"currency", func(e *service.WaffoPancakeWebhookEvent) { e.Data.Currency = "USD" }},
		{"amount", func(e *service.WaffoPancakeWebhookEvent) { e.Data.Subtotal = "10.00" }},
		{"payment", func(e *service.WaffoPancakeWebhookEvent) { e.Data.PaymentStatus = "failed" }},
		{"payment_time", func(e *service.WaffoPancakeWebhookEvent) { e.Data.PaymentTimestamp = cutoff.Format(time.RFC3339) }},
		{"payment_time", func(e *service.WaffoPancakeWebhookEvent) { e.Data.PaymentTimestamp = "" }},
	} {
		bad := event
		tc.mutate(&bad)
		_, err := service.VerifyPancakePayment(t.Context(), &bad)
		require.ErrorIs(t, err, service.ErrPancakeUnverified)
		current := model.GetTopUpByTradeNo(order.TradeNo)
		require.NotNil(t, current)
		assert.Equal(t, tc.reason, current.PancakeReview)
		require.Error(t, model.ManualCompleteTopUp(order.TradeNo, ""))
	}
	_, err := service.VerifyConfiguredWaffoPancakeWebhook(`{"mode":"prod"}`, "invalid")
	require.Error(t, err)
	event.Data.Subtotal = ""
	lookupFailed = true
	_, err = service.VerifyPancakePayment(t.Context(), &event)
	require.Error(t, err)
	assert.NotErrorIs(t, err, service.ErrPancakeUnverified)
	lookupFailed = false
	lookup = fmt.Sprintf(`{"data":{"payment":{"id":"PAY_1","orderId":"ORD_1","orderMerchantExternalId":%q,"status":"succeeded","refundStatus":"none","snapshotAmountDetails":{"currency":"CNY","subtotal":"10.01","taxAmount":"1.00","total":"11.01"}}}}`, order.TradeNo)
	trade, err := service.VerifyPancakePayment(t.Context(), &event)
	require.NoError(t, err)
	assert.Equal(t, order.TradeNo, trade)
	require.NoError(t, model.RechargeWaffoPancake(trade))
	trade, err = service.VerifyPancakePayment(t.Context(), &event)
	require.NoError(t, err)
	assert.Empty(t, trade)
	require.NoError(t, db.First(&user, user.Id).Error)
	assert.Equal(t, 5005000, user.Quota)
	reject = true
	assert.Contains(t, invoke(req, RequestWaffoPancakePay), "Failed to start payment")
	var failed model.TopUp
	require.NoError(t, db.Last(&failed).Error)
	assert.Equal(t, common.TopUpStatusFailed, failed.Status)
	reject, timeout = false, true
	assert.Contains(t, invoke(req, RequestWaffoPancakePay), "Failed to start payment")
	var unknown model.TopUp
	require.NoError(t, db.Last(&unknown).Error)
	assert.Equal(t, "checkout_unknown", unknown.PancakeReview)
	assert.Equal(t, common.TopUpStatusPending, unknown.Status)
	assert.Equal(t, 3, calls)
	event.Data.Subtotal = "10.01"
	event.Data.PaymentTimestamp = time.Now().UTC().Format(time.RFC3339)
	event.Data.OrderMerchantExternalID = unknown.TradeNo
	_, err = service.VerifyPancakePayment(t.Context(), &event)
	require.ErrorIs(t, err, service.ErrPancakeUnverified)
	unknown = model.TopUp{}
	require.NoError(t, db.Last(&unknown).Error)
	assert.Equal(t, "duplicate", unknown.PancakeReview)

	// A payment can reach the webhook before the checkout request returns an error.
	beforeReply = func() {
		var early model.TopUp
		require.NoError(t, db.Last(&early).Error)
		event.Data.OrderMerchantExternalID = early.TradeNo
		event.Data.PaymentID = "PAY_early"
		event.Data.PaymentTimestamp = time.Now().UTC().Format(time.RFC3339)
		trade, err := service.VerifyPancakePayment(t.Context(), &event)
		require.NoError(t, err)
		require.NoError(t, model.RechargeWaffoPancake(trade))
	}
	assert.Contains(t, invoke(req, RequestWaffoPancakePay), "Failed to start payment")
	beforeReply = nil
	early := model.GetTopUpByTradeNo(event.Data.OrderMerchantExternalID)
	require.NotNil(t, early)
	assert.Equal(t, common.TopUpStatusSuccess, early.Status)
	assert.Empty(t, early.PancakeReview)
	assert.Equal(t, 4, calls)
	timeout = false

	for _, mode := range []string{"test", "prod"} {
		common.OptionMap["WaffoPancakeExchange"] = fmt.Sprintf(`{"enabled":true,"environment":%q,"overrides":{"USD":"7.20"}}`, mode)
		multi = true
		assert.Contains(t, invoke(WaffoPancakePayRequest{Direction: "currencies"}, RequestWaffoPancakeAmount), `["CNY","USD"]`)
		req = WaffoPancakePayRequest{Direction: "pay", Value: "1.39", Currency: "USD"}
		body = invoke(req, RequestWaffoPancakeAmount)
		require.NoError(t, common.UnmarshalJsonStr(body, &preview))
		require.Equal(t, "10.008", preview.Data.Quote.Credit)
		req.Confirmation = preview.Data.Confirmation
		multi = false
		assert.Contains(t, invoke(req, RequestWaffoPancakePay), "unavailable")
		multi = true
		require.Contains(t, invoke(req, RequestWaffoPancakePay), "checkout.invalid")
		var usd model.TopUp
		require.NoError(t, db.Last(&usd).Error)
		common.OptionMap["WaffoPancakeExchange"] = `{"enabled":false,"source":"wise","overrides":{"USD":"7.30"}}`
		assert.Contains(t, invoke(req, RequestWaffoPancakePay), "Payment quote changed")
		assert.Contains(t, invoke(WaffoPancakePayRequest{Amount: 10}, RequestWaffoPancakeAmount), "10.00")
		event.Mode = mode
		event.Data.OrderMerchantExternalID = usd.TradeNo
		event.Data.PaymentID = "PAY_" + mode
		event.Data.PaymentTimestamp = time.Now().UTC().Format(time.RFC3339)
		event.Data.Currency = "USD"
		event.Data.Subtotal, event.Data.TaxAmount, event.Data.Total, event.Data.ChargedAmount = "1.39", "0.11", "1.50", "1.50"
		trade, err := service.VerifyPancakePayment(t.Context(), &event)
		require.NoError(t, err)
		view := model.GetTopUpByTradeNo(usd.TradeNo)
		require.NotNil(t, view)
		presentPancakeOrders([]*model.TopUp{view}, true, time.Now().Unix())
		require.Equal(t, "7.2", view.Pancake.Rate)
		if mode == "test" {
			assert.Empty(t, trade)
			assert.Equal(t, "test", view.Status)
			require.Error(t, model.ManualCompleteTopUp(usd.TradeNo, ""))
			require.NoError(t, db.First(&user, user.Id).Error)
			assert.Equal(t, 10010000, user.Quota)
			continue
		}
		require.Equal(t, "paid", view.Status)
		require.Equal(t, usd.TradeNo, trade)
		require.NoError(t, model.ManualCompleteTopUp(usd.TradeNo, ""))
		require.NoError(t, model.RechargeWaffoPancake(usd.TradeNo))
		require.NoError(t, db.First(&user, user.Id).Error)
		assert.Equal(t, 15014000, user.Quota)
	}
}

func TestPancakeWalletDirectCheckout(t *testing.T) {
	db := setupModelListControllerTestDB(t)
	require.NoError(t, db.AutoMigrate(&model.TopUp{}))
	user := model.User{Id: 9837, Username: "buyer", Email: "buyer@example.com", Group: "default", Status: common.UserStatusEnabled}
	expectedEmail := user.Email
	require.NoError(t, db.Create(&user).Error)
	confirmPaymentComplianceForTest(t)
	oldAddress, oldReturn := system_setting.ServerAddress, setting.WaffoPancakeReturnURL
	t.Cleanup(func() { system_setting.ServerAddress, setting.WaffoPancakeReturnURL = oldAddress, oldReturn })
	system_setting.ServerAddress, setting.WaffoPancakeReturnURL = "https://wallet.example/", ""
	expectedReturn := "https://wallet.example/wallet"
	options, unitPrice := common.OptionMap, setting.WaffoPancakeUnitPrice
	display := operation_setting.GetGeneralSetting().QuotaDisplayType
	t.Cleanup(func() {
		common.OptionMap, setting.WaffoPancakeUnitPrice = options, unitPrice
		operation_setting.GetGeneralSetting().QuotaDisplayType = display
	})
	common.OptionMap = map[string]string{"WaffoPancakeExchange": `{"enabled":false,"environment":"test"}`}
	setting.WaffoPancakeUnitPrice = 1
	operation_setting.GetGeneralSetting().QuotaDisplayType = operation_setting.QuotaDisplayTypeUSD
	var method string
	var checkoutErr string
	var inlineQR bool
	qrSubmissions := 0
	recoveryReads := 0
	submissions := 0
	setupPancakeCheckout(t, func(req *http.Request) (*http.Response, error) {
		if req.URL.Host == "qr.alipayplus.com" {
			assert.Equal(t, "/showQrImage", req.URL.Path)
			assert.Empty(t, req.Header.Get("X-Order-Key"))
			assert.Empty(t, req.Header.Get("Referer"))
			// A PNG encoding https://qr.alipay.com/test-payment, as embedded by the image endpoint.
			return pancakeTestResponse(200, `<html><body><img src="data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAHsAAAB7AQAAAAB8vMLSAAABM0lEQVRIx+3VsbHDIAwAUPlc0NkLcOc16LxSWMDEC/ivpI41uGMB6Ci46Mu+5DtpPnIfCopXCCwkGehzBfhCExC6UkcfE4ATgqfsAxhtqYoBLMKIvOsLUPr7POVL4Gn12l4AyhhX6vPb1RvA+eAAXt/eEtQAXlht4TPPZ2gAxjRPDxWT6qVQ6jL3yWh+LicErzuciLMIzxgSWBQlNf2QGPAohBK6EpwQStwUuALjKx8CCDdVHdbFPLMuAHDI37fnkoTgudzi3fCxYii0zRyA8t8zNMHzTTl/1VKQAunBxM0AzGLY65QbIoCaSAi09xC3qfNnaTfgiHE0RCQhcM8RDCo4PEdOC8BSn6CCqhfAx7XEjK/ClUDpV27Tjxn0P+zz42H0WR9NOObHAPvQlcL3t3YJfgHqFcmhFidUfgAAAABJRU5ErkJggg=="></body></html>`), nil
		}
		if req.URL.Host == "cashier-sandbox.waffo.com" {
			assert.Empty(t, req.Header.Get("Authorization"))
			assert.Empty(t, req.Header.Get("X-Merchant-Id"))
			if method == "alipay" {
				if req.URL.Path == "/order-key-from-pancake" {
					return pancakeTestResponse(200, `<script>const order={key:"order-key-from-pancake",mid:"merchant",lang:"zh-Hans",testMode:true,paymentOrderId:null,paymentInfo:{},payMethodGroups:[{list:[{countryCode:"CHN",id:"pm42",name:"ALIPAY",requiredParams:{},requiredParamsDetail:{},needChannelDecision:false,channelIds:["ch1"],channelPreParams:null,availableForNow:true}]}]}</script>`), nil
				}
				if req.Method == http.MethodGet {
					assert.True(t, strings.HasSuffix(req.URL.Path, "/getCashierOrderRemote"))
					assert.Equal(t, "order-key-from-pancake", req.Header.Get("X-Order-Key"))
					recoveryReads++
					if checkoutErr == "submit timeout" {
						return nil, context.DeadlineExceeded
					}
				} else {
					qrSubmissions++
					assert.Equal(t, http.MethodPost, req.Method)
					assert.True(t, strings.HasSuffix(req.URL.Path, "/submitPaymentRemote"))
					if checkoutErr == "submit timeout" || checkoutErr == "lost response" {
						return nil, io.EOF
					}
					var post struct{ Payload string }
					require.NoError(t, common.DecodeJson(req.Body, &post))
					payload, err := base64.RawURLEncoding.DecodeString(post.Payload)
					require.NoError(t, err)
					assert.JSONEq(t, `[{"orderKey":1,"payMethodId":2,"requiredParamValueMap":3,"channelIds":4,"country":6,"frozenDisplayLang":7},"order-key-from-pancake","pm42",{},[5],"ch1","CHN","zh-Hans"]`, string(payload))
				}
				return pancakeTestResponse(200, `{"type":"result","data":"[{\"_\":1},{\"data\":2},{\"key\":3,\"mid\":4,\"payMethodName\":5,\"paymentInfo\":6},\"order-key-from-pancake\",\"merchant\",\"ALIPAY\",{\"codeType\":7,\"code\":8,\"channelExpireTime\":9,\"mockRequest\":10},\"QR_CODE\",\"https://qr.alipayplus.com/showQrImage?code=TEST&picSize=M\",4070908800000,true]"}`), nil
			}
			assert.Equal(t, http.MethodGet, req.Method)
			if req.URL.Path == "/order-key-from-pancake" {
				return pancakeTestResponse(200, `<script>const order={key:"order-key-from-pancake",mid:"merchant",payMethodName:"WECHATPAY",paymentInfo:{mockRequest:true,code:a,codeType:"QR_CODE"}}</script>`), nil
			}
			assert.True(t, strings.HasSuffix(req.URL.Path, "/getCashierOrderRemote"))
			assert.Equal(t, "order-key-from-pancake", req.Header.Get("X-Order-Key"))
			assert.Equal(t, "merchant", req.Header.Get("X-Mid"))
			data := `[{"_":1},{"data":2},{"order":3},{"key":4,"mid":5,"payMethodName":6,"paymentInfo":7},"order-key-from-pancake","merchant","WECHATPAY",{"codeType":8,"code":9,"channelExpireTime":10,"mockRequest":11},"QR_CODE","https://example.test/mock-pay",4070908800000,true]`
			switch checkoutErr {
			case "wrong order":
				data = strings.Replace(data, "order-key-from-pancake", "another-order", 1)
			case "wrong method":
				data = strings.Replace(data, "WECHATPAY", "ALIPAY", 1)
			case "expired":
				data = strings.Replace(data, "4070908800000", "1234", 1)
			case "bad reference":
				data = strings.Replace(data, `"code":9`, `"code":-1`, 1)
			case "wrong merchant":
				data = strings.Replace(data, "merchant", "other", 1)
			case "wrong environment":
				data = strings.Replace(data, "true", "null", 1)
			case "returned email":
				data = strings.Replace(data, "mock-pay", "mock-pay?email=orders%40merchant.example", 1)
			}
			return pancakeTestResponse(200, fmt.Sprintf(`{"type":"result","data":%q}`, data)), nil
		}
		var payload struct {
			BuyerIdentity, BuyerEmail, CheckoutSessionID, Language, UserTerminal string
			SuccessURL                                                           string
			IncludePaymentMethods                                                []string
			BillingDetail                                                        *struct {
				Country    string
				IsBusiness *bool
			}
		}
		if err := common.DecodeJson(req.Body, &payload); err != nil {
			return nil, err
		}
		switch req.URL.Path {
		case "/v1/actions/auth/issue-session-token":
			assert.Equal(t, service.WaffoPancakeBuyerIdentityFromUserID(user.Id), payload.BuyerIdentity)
			return pancakeTestResponse(200, `{"data":{"token":"buyer-fixture","expiresAt":"2099-01-01T00:00:00Z"}}`), nil
		case "/v1/actions/checkout/create-session":
			assert.Equal(t, expectedEmail, payload.BuyerEmail)
			assert.Equal(t, expectedReturn, payload.SuccessURL)
			if method == "" {
				assert.Empty(t, payload.IncludePaymentMethods)
				assert.Nil(t, payload.BillingDetail)
			} else {
				assert.Equal(t, []string{method}, payload.IncludePaymentMethods)
				if assert.NotNil(t, payload.BillingDetail) {
					assert.Equal(t, "CN", payload.BillingDetail.Country)
					assert.Equal(t, new(false), payload.BillingDetail.IsBusiness)
				}
			}
			return pancakeTestResponse(200, `{"data":{"sessionId":"cs_local","checkoutUrl":"https://pancake.waffo.ai/checkout/test","expiresAt":"2099-01-01T00:00:00Z"}}`), nil
		case "/v1/actions/onetime-order/create-order":
			submissions++
			assert.Equal(t, "api.waffo.ai", req.URL.Host)
			assert.Equal(t, "Bearer buyer-fixture", req.Header.Get("Authorization"))
			assert.Empty(t, req.Header.Get("X-Merchant-Id"))
			assert.Equal(t, "test", req.Header.Get("X-Environment"))
			assert.NotEmpty(t, req.Header.Get("X-Idempotency-Key"))
			assert.Equal(t, "cs_local", payload.CheckoutSessionID)
			assert.Equal(t, "zh-Hans", payload.Language)
			assert.Equal(t, expectedEmail, payload.BuyerEmail)
			assert.Equal(t, "web", payload.UserTerminal)
			require.NotNil(t, payload.BillingDetail)
			assert.Equal(t, "CN", payload.BillingDetail.Country)
			require.NotNil(t, payload.BillingDetail.IsBusiness)
			assert.False(t, *payload.BillingDetail.IsBusiness)
			switch checkoutErr {
			case "fields":
				return pancakeTestResponse(400, `{"errors":[{"message":"Invalid input"}]}`), nil
			case "timeout":
				return nil, context.DeadlineExceeded
			case "untrusted":
				return pancakeTestResponse(200, `{"data":{"checkoutUrl":"https://cashier-sandbox.waffo.com.example.com"}}`), nil
			}
			if inlineQR {
				return pancakeTestResponse(200, `{"data":{"checkoutUrl":"https://cashier-sandbox.waffo.com/order-key-from-pancake"}}`), nil
			}
			return pancakeTestResponse(200, `{"data":{"checkoutUrl":"https://cashier-sandbox.waffo.com/pay","nextCheckoutUrl":"https://pancake.waffo.ai/next"}}`), nil
		}
		return nil, fmt.Errorf("unexpected checkout endpoint %s", req.URL.Path)
	})
	pay := func(country string) string {
		rec := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(rec)
		c.Set("id", user.Id)
		c.Request = httptest.NewRequest(http.MethodPost, "/", strings.NewReader(fmt.Sprintf(`{"amount":10,"checkout_method":%q,"billing_country":%q,"inline_qr":%t,"id":42,"email":"wrong@example.com","buyer_identity":"wrong"}`, method, country, inlineQR)))
		RequestWaffoPancakePay(c)
		return rec.Body.String()
	}
	for _, method = range []string{"wechat", "alipay"} {
		body := pay("CN")
		assert.Contains(t, body, "https://cashier-sandbox.waffo.com/pay")
		assert.NotContains(t, body, "buyer-fixture")
	}
	assert.NotContains(t, pay(""), "order_id")
	assert.NotContains(t, pay("US"), "order_id")
	method = "card"
	assert.NotContains(t, pay("CN"), "order_id")
	system_setting.ServerAddress, expectedReturn = "http://localhost:3000", ""
	method = ""
	assert.Contains(t, pay(""), "https://pancake.waffo.ai/checkout/test#token=buyer-fixture")
	expectedReturn = "https://dashboard.example/wallet"
	setting.WaffoPancakeReturnURL = expectedReturn
	method = "wechat"
	checkoutErr = "fields"
	assert.Contains(t, pay("CN"), "https://pancake.waffo.ai/checkout/test#token=buyer-fixture")
	for _, checkoutErr = range []string{"timeout", "untrusted"} {
		body := pay("CN")
		assert.Contains(t, body, `"checkout_pending":true`)
		assert.Contains(t, body, "order_id")
		assert.NotContains(t, body, "checkout_url")
		assert.NotContains(t, body, "buyer-fixture")
	}
	const withID = `{"environment":"test","fallback_email":"orders@merchant.example","fallback_email_use_id":true}`
	common.OptionMap["WaffoPancakeExchange"] = withID
	checkoutErr, inlineQR = "", true
	body := pay("CN")
	assert.Contains(t, body, `"payment_code":"https://example.test/mock-pay"`)
	assert.NotContains(t, body, "checkout_url")
	assert.NotContains(t, body, "order-key-from-pancake")
	assert.NotContains(t, body, "buyer-fixture")
	for _, checkoutErr = range []string{"wrong order", "wrong method", "wrong merchant", "wrong environment", "expired", "bad reference", "fields", "untrusted"} {
		body = pay("CN")
		assert.Contains(t, body, `"checkout_pending":true`, checkoutErr)
		assert.NotContains(t, body, "payment_code", checkoutErr)
		assert.NotContains(t, body, "checkout_url", checkoutErr)
		assert.NotContains(t, body, "buyer-fixture", checkoutErr)
	}
	checkoutErr = ""
	method = "alipay"
	body = pay("CN")
	assert.Contains(t, body, `"payment_code":"https://qr.alipay.com/test-payment"`)
	assert.NotContains(t, body, "showQrImage")
	assert.Equal(t, 1, qrSubmissions)
	checkoutErr = "submit timeout"
	assert.Contains(t, pay("CN"), `"checkout_pending":true`)
	assert.Equal(t, 2, qrSubmissions)
	checkoutErr = "lost response"
	assert.Contains(t, pay("CN"), `"payment_code":"https://qr.alipay.com/test-payment"`)
	assert.Equal(t, 3, qrSubmissions)
	assert.Equal(t, 2, recoveryReads)
	checkoutErr = ""
	require.NoError(t, db.Model(&user).Update("email", "").Error)
	expectedEmail = ""
	common.OptionMap["WaffoPancakeExchange"] = `{"environment":"test"}`
	assert.NotContains(t, pay("CN"), "order_id")
	common.OptionMap["WaffoPancakeExchange"] = withID
	inlineQR = false
	assert.Contains(t, pay("CN"), "https://pancake.waffo.ai/checkout/test#token=buyer-fixture")
	assert.Equal(t, 17, submissions)

	inlineQR = true
	expectedEmail = "9837@merchant.example"
	body = pay("CN")
	assert.Contains(t, body, `"payment_code":"https://qr.alipay.com/test-payment"`)
	assert.NotContains(t, body, "merchant.example")
	assert.NotContains(t, body, "session_id")
	method, expectedEmail = "wechat", "orders@merchant.example"
	common.OptionMap["WaffoPancakeExchange"] = `{"environment":"test","fallback_email":"orders@merchant.example"}`
	body = pay("CN")
	assert.Contains(t, body, `"payment_code":"https://example.test/mock-pay"`)
	assert.NotContains(t, body, "merchant.example")
	for _, checkoutErr = range []string{"fields", "returned email"} {
		body = pay("CN")
		assert.Contains(t, body, `"checkout_pending":true`)
		assert.NotContains(t, body, "merchant.example")
		assert.NotContains(t, body, "checkout_url")
		assert.NotContains(t, body, "buyer-fixture")
	}
	require.NoError(t, db.First(&user, user.Id).Error)
	assert.Empty(t, user.Email)
}

func setupPancakeCheckout(t *testing.T, handler pancakeTestTransport) {
	t.Helper()
	client := http.DefaultClient
	id, key, store, product := setting.WaffoPancakeMerchantID, setting.WaffoPancakePrivateKey, setting.WaffoPancakeStoreID, setting.WaffoPancakeProductID
	t.Cleanup(func() {
		http.DefaultClient = client
		setting.WaffoPancakeMerchantID, setting.WaffoPancakePrivateKey = id, key
		setting.WaffoPancakeStoreID, setting.WaffoPancakeProductID = store, product
	})
	setting.WaffoPancakeMerchantID = "MER_1234567890123456789012"
	setting.WaffoPancakePrivateKey, _ = newEpayRSAKeyPairForTest(t)
	setting.WaffoPancakeStoreID = "STO_1234567890123456789012"
	setting.WaffoPancakeProductID = pancakeTestProduct
	http.DefaultClient = &http.Client{Transport: handler}
}

func pancakeTestResponse(status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body))}
}

func TestPancakeWalletProductPrices(t *testing.T) {
	const returnURL = "https://wallet.example/return"
	const newProduct = "PROD_2222222222222222222222"
	var createdStores, createdProducts, publishes int
	var targetStore string
	setupPancakeCheckout(t, func(req *http.Request) (*http.Response, error) {
		assert.Empty(t, req.Header.Get("X-Environment"))
		switch req.URL.Path {
		case "/v1/actions/store/create-store":
			createdStores++
			return pancakeTestResponse(200, `{"data":{"store":{"id":"STO_3333333333333333333333"}}}`), nil
		case "/v1/actions/onetime-product/create-product":
			createdProducts++
			var body struct {
				StoreID, SuccessURL string
				Prices              map[string]struct{ Amount, TaxCategory string }
			}
			require.NoError(t, common.DecodeJson(req.Body, &body))
			assert.Equal(t, targetStore, body.StoreID)
			assert.Equal(t, returnURL, body.SuccessURL)
			want := map[string]string{
				"CNY": "1.00", "USD": "1.00", "EUR": "1.00",
				"GBP": "1.00", "HKD": "8.00", "JPY": "100",
			}
			require.Len(t, body.Prices, len(want))
			for currency, amount := range want {
				assert.Equal(t, amount, body.Prices[currency].Amount, currency)
				assert.Equal(t, "saas", body.Prices[currency].TaxCategory, currency)
			}
		case "/v1/actions/onetime-product/publish-product":
			publishes++
			return pancakeTestResponse(400, `{"errors":[{"message":"No test version found. Create or update the product in test environment first"}]}`), nil
		default:
			return nil, fmt.Errorf("unexpected product request: %s", req.URL.Path)
		}
		return pancakeTestResponse(200, fmt.Sprintf(`{"data":{"product":{"id":%q,"storeId":%q,"status":"active"}}}`, newProduct, targetStore)), nil
	})
	originalStore := setting.WaffoPancakeStoreID
	for _, tc := range []struct {
		name, store, request string
		creates              int
	}{
		{"new store", "STO_3333333333333333333333", fmt.Sprintf(`{"return_url":%q}`, returnURL), 1},
		{"existing store", originalStore, fmt.Sprintf(`{"store_id":%q,"return_url":%q}`, originalStore, returnURL), 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			targetStore, createdStores, createdProducts, publishes = tc.store, 0, 0, 0
			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			c.Request = httptest.NewRequest(http.MethodPost, "/api/option/waffo-pancake/pair", strings.NewReader(tc.request))
			CreateWaffoPancakePair(c)
			assert.Zero(t, publishes, "creating in production must not promote a test version")
			assert.Equal(t, 1, createdProducts)
			assert.Equal(t, tc.creates, createdStores)
			var result struct {
				Message string
				Data    struct {
					StoreID   string `json:"store_id"`
					ProductID string `json:"product_id"`
				}
			}
			require.NoError(t, common.DecodeJson(w.Body, &result))
			require.Equal(t, "success", result.Message)
			assert.Equal(t, tc.store, result.Data.StoreID)
			assert.Equal(t, newProduct, result.Data.ProductID)
			assert.Equal(t, originalStore, setting.WaffoPancakeStoreID)
			assert.Equal(t, pancakeTestProduct, setting.WaffoPancakeProductID)
		})
	}
}

func TestPancakePlanProductStaysInKeyEnvironment(t *testing.T) {
	var requests []string
	setupPancakeCheckout(t, func(req *http.Request) (*http.Response, error) {
		requests = append(requests, req.URL.Path)
		assert.Empty(t, req.Header.Get("X-Environment"))
		return pancakeTestResponse(200, fmt.Sprintf(`{"data":{"product":{"id":%q,"storeId":%q,"status":"active"}}}`, pancakeTestProduct, setting.WaffoPancakeStoreID)), nil
	})
	id, err := service.CreateWaffoPancakeProductForPlan(t.Context(), setting.WaffoPancakeMerchantID, setting.WaffoPancakePrivateKey, setting.WaffoPancakeStoreID, "Plan", "10.00", "")
	require.NoError(t, err)
	assert.Equal(t, pancakeTestProduct, id)
	assert.Equal(t, []string{"/v1/actions/onetime-product/create-product"}, requests, "a test version must not be promoted to production")
}

func TestPancakeRejectsUnusableCreatedProduct(t *testing.T) {
	for _, tc := range []struct{ name, id, store, status string }{
		{"inactive", pancakeTestProduct, "STO_1234567890123456789012", "inactive"},
		{"invalid ID", "PROD_", "STO_1234567890123456789012", "active"},
		{"another store", pancakeTestProduct, "STO_3333333333333333333333", "active"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setupPancakeCheckout(t, func(req *http.Request) (*http.Response, error) {
				require.Equal(t, "/v1/actions/onetime-product/create-product", req.URL.Path)
				return pancakeTestResponse(200, fmt.Sprintf(`{"data":{"product":{"id":%q,"storeId":%q,"status":%q}}}`, tc.id, tc.store, tc.status)), nil
			})
			id, err := service.CreateWaffoPancakePrimaryProduct(t.Context(), setting.WaffoPancakeMerchantID, setting.WaffoPancakePrivateKey, setting.WaffoPancakeStoreID, "")
			require.Error(t, err)
			assert.Empty(t, id)
		})
	}
}

func TestPancakeProductFailureOnlyOrphansANewStore(t *testing.T) {
	createdStores := 0
	setupPancakeCheckout(t, func(req *http.Request) (*http.Response, error) {
		if req.URL.Path == "/v1/actions/store/create-store" {
			createdStores++
			return pancakeTestResponse(200, `{"data":{"store":{"id":"STO_3333333333333333333333"}}}`), nil
		}
		require.Equal(t, "/v1/actions/onetime-product/create-product", req.URL.Path)
		return pancakeTestResponse(400, `{"errors":[{"message":"product rejected"}]}`), nil
	})
	blank := " "
	for _, store := range []*string{&blank, &setting.WaffoPancakeStoreID, nil} {
		result, err := service.CreateWaffoPancakePrimaryPair(t.Context(), setting.WaffoPancakeMerchantID, setting.WaffoPancakePrivateKey, "", store)
		require.Error(t, err)
		require.NotNil(t, result)
		assert.Empty(t, result.ProductID)
		assert.Equal(t, store == nil, result.OrphanStore)
		if store == nil {
			assert.Equal(t, "STO_3333333333333333333333", result.StoreID)
		}
	}
	assert.Equal(t, 1, createdStores)
}

func TestWaffoPancakeCheckoutCurrencies(t *testing.T) {
	setupPancakeCheckout(t, func(req *http.Request) (*http.Response, error) {
		switch req.URL.Path {
		case "/v1/graphql":
			return pancakeTestResponse(200, fmt.Sprintf(`{"data":{"stores":[{"id":%q,"status":"active","onetimeProducts":[{"id":%q,"status":"active","prices":[{"currency":"CNY"}]}]}]}}`, setting.WaffoPancakeStoreID, pancakeTestProduct)), nil
		case "/v1/actions/auth/issue-session-token":
			return pancakeTestResponse(200, `{"data":{"token":"fixture"}}`), nil
		case "/v1/actions/checkout/create-session":
			var body struct{ ProductID, Currency string }
			if err := common.DecodeJson(req.Body, &body); err != nil {
				return nil, err
			}
			if body.ProductID == pancakeTestProduct && body.Currency != "CNY" {
				return pancakeTestResponse(400, fmt.Sprintf(`{"errors":[{"message":"Currency %s is not supported for this product"}]}`, body.Currency)), nil
			}
			if body.ProductID != pancakeTestProduct {
				assert.Equal(t, "USD", body.Currency)
			}
			return pancakeTestResponse(200, `{"data":{"sessionId":"session","checkoutUrl":"https://checkout.invalid"}}`), nil
		default:
			return nil, fmt.Errorf("unexpected request: %s", req.URL.Path)
		}
	})
	catalog, err := service.ListWaffoPancakeCatalog(t.Context(), setting.WaffoPancakeMerchantID, setting.WaffoPancakePrivateKey)
	require.NoError(t, err)
	require.Len(t, catalog.Stores, 1)
	require.Len(t, catalog.Stores[0].OnetimeProducts, 1)
	params := &service.WaffoPancakeCreateSessionParams{
		ProductID: catalog.Stores[0].OnetimeProducts[0].ID, BuyerIdentity: "fixture", OrderMerchantExternalID: "WAFFO_PANCAKE-1",
	}
	_, err = service.CreateWaffoPancakeCheckoutSession(t.Context(), params)
	require.ErrorContains(t, err, "Currency USD is not supported for this product")
	params.Currency = "CNY"
	_, err = service.CreateWaffoPancakeCheckoutSession(t.Context(), params)
	require.NoError(t, err)
	params.Currency = ""
	params.ProductID = "PROD_2222222222222222222222"
	for _, trade := range []string{"WAFFO_PANCAKE-2", "WAFFO_PANCAKE_SUB-1"} {
		params.OrderMerchantExternalID = trade
		_, err = service.CreateWaffoPancakeCheckoutSession(t.Context(), params)
		require.NoError(t, err)
	}
}

func TestFormatWaffoPancakeAmount_UsesDisplayPriceString(t *testing.T) {
	testCases := []struct {
		name     string
		amount   float64
		expected string
	}{
		{name: "whole amount", amount: 29, expected: "29.00"},
		{name: "decimal amount", amount: 29.9, expected: "29.90"},
		{name: "round half up to cents", amount: 29.999, expected: "30.00"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.expected, formatWaffoPancakeAmount(tc.amount))
		})
	}
}

func TestGetWaffoPancakePayMoney(t *testing.T) {
	originalUnitPrice := setting.WaffoPancakeUnitPrice
	originalQuotaDisplayType := operation_setting.GetGeneralSetting().QuotaDisplayType
	originalDiscounts := make(map[int]float64, len(operation_setting.GetPaymentSetting().AmountDiscount))
	maps.Copy(originalDiscounts, operation_setting.GetPaymentSetting().AmountDiscount)
	originalTopupGroupRatio := common.TopupGroupRatio2JSONString()

	t.Cleanup(func() {
		setting.WaffoPancakeUnitPrice = originalUnitPrice
		operation_setting.GetGeneralSetting().QuotaDisplayType = originalQuotaDisplayType
		operation_setting.GetPaymentSetting().AmountDiscount = originalDiscounts
		require.NoError(t, common.UpdateTopupGroupRatioByJSONString(originalTopupGroupRatio))
	})

	setting.WaffoPancakeUnitPrice = 2.5
	operation_setting.GetPaymentSetting().AmountDiscount = map[int]float64{
		10:                           0.8,
		int(common.QuotaPerUnit * 3): 0.5,
		20:                           0,
	}
	require.NoError(t, common.UpdateTopupGroupRatioByJSONString(`{"default":1,"vip":1.2}`))

	testCases := []struct {
		name             string
		amount           int64
		group            string
		quotaDisplayType string
		expected         float64
	}{
		{
			name:             "currency display applies unit price group ratio and discount",
			amount:           10,
			group:            "vip",
			quotaDisplayType: operation_setting.QuotaDisplayTypeUSD,
			expected:         24,
		},
		{
			name:             "tokens display converts quota to display units before pricing",
			amount:           int64(common.QuotaPerUnit * 3),
			group:            "vip",
			quotaDisplayType: operation_setting.QuotaDisplayTypeTokens,
			expected:         4.5,
		},
		{
			name:             "non-positive discount falls back to no discount",
			amount:           20,
			group:            "default",
			quotaDisplayType: operation_setting.QuotaDisplayTypeUSD,
			expected:         50,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			operation_setting.GetGeneralSetting().QuotaDisplayType = tc.quotaDisplayType
			actual := getWaffoPancakePayMoney(tc.amount, tc.group)
			require.InDelta(t, tc.expected, actual, 0.000001)
		})
	}
}
