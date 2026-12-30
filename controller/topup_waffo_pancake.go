package controller

import (
	"crypto/hmac"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/mail"
	"net/url"
	"strings"
	"time"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/logger"
	"github.com/QuantumNous/new-api/model"
	"github.com/QuantumNous/new-api/service"
	"github.com/QuantumNous/new-api/setting"
	"github.com/QuantumNous/new-api/setting/operation_setting"
	"github.com/gin-gonic/gin"
	"github.com/shopspring/decimal"
	"github.com/thanhpk/randstr"
)

type WaffoPancakePayRequest struct {
	Amount         int64  `json:"amount"`
	Direction      string `json:"direction"`
	Value          string `json:"value"`
	Currency       string `json:"currency"`
	Confirmation   string `json:"confirmation"`
	CheckoutMethod string `json:"checkout_method"`
	BillingCountry string `json:"billing_country"`
	InlineQR       bool   `json:"inline_qr"`
}

func RequestWaffoPancakeAmount(c *gin.Context) {
	var req WaffoPancakePayRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		paymentError(c, common.NewMessage("Invalid parameters"))
		return
	}

	cfg, err := service.PancakeSettings()
	if err != nil || cfg.Enabled && !isWaffoPancakeTopUpEnabled() {
		paymentError(c, common.NewMessage("Waffo Pancake configuration is incomplete"))
		return
	}
	if cfg.Enabled && req.Direction == "currencies" {
		currencies, err := cfg.WalletCurrencies(c.Request.Context(), false)
		if err != nil {
			paymentError(c, common.NewMessage("Failed to fetch the catalog"))
			return
		}
		c.JSON(http.StatusOK, gin.H{"message": "success", "data": gin.H{"currencies": currencies, "country": pancakeCountry(c), "environment": cfg.Environment}})
		return
	}
	q, confirmation, err := userPancakeQuote(c.Request.Context(), c.GetInt("id"), req, cfg, false)
	if err != nil {
		paymentError(c, err)
		return
	}
	if !cfg.Enabled {
		c.JSON(http.StatusOK, gin.H{"message": "success", "data": q.Price})
		return
	}
	c.JSON(http.StatusOK, gin.H{"message": "success", "data": gin.H{"quote": q, "confirmation": confirmation}})
}

func getWaffoPancakePayMoney(amount int64, group string) float64 {
	dAmount := decimal.NewFromInt(amount)
	if operation_setting.GetQuotaDisplayType() == operation_setting.QuotaDisplayTypeTokens {
		dAmount = dAmount.Div(decimal.NewFromFloat(common.QuotaPerUnit))
	}

	topupGroupRatio := common.GetTopupGroupRatio(group)
	if topupGroupRatio == 0 {
		topupGroupRatio = 1
	}

	discount := 1.0
	if ds, ok := operation_setting.GetPaymentSetting().AmountDiscount[int(amount)]; ok && ds > 0 {
		discount = ds
	}

	payMoney := dAmount.
		Mul(decimal.NewFromFloat(setting.WaffoPancakeUnitPrice)).
		Mul(decimal.NewFromFloat(topupGroupRatio)).
		Mul(decimal.NewFromFloat(discount))

	return payMoney.InexactFloat64()
}

func normalizeWaffoPancakeTopUpAmount(amount int64) int64 {
	if operation_setting.GetQuotaDisplayType() != operation_setting.QuotaDisplayTypeTokens {
		return amount
	}

	normalized := decimal.NewFromInt(amount).
		Div(decimal.NewFromFloat(common.QuotaPerUnit)).
		IntPart()
	if normalized < 1 {
		return 1
	}
	return normalized
}

func formatWaffoPancakeAmount(payMoney float64) string {
	return decimal.NewFromFloat(payMoney).StringFixed(2)
}

func getWaffoPancakeBuyerEmail(user *model.User) string {
	if user != nil && strings.TrimSpace(user.Email) != "" {
		return user.Email
	}
	return ""
}

// The admin config endpoints below accept typed-but-not-yet-saved creds in
// the body and fall back to persisted creds when the body is blank (see
// resolveWaffoPancakeAdminCreds). Only SaveWaffoPancake writes to OptionMap.

type saveWaffoPancakeRequest struct {
	Exchange   *service.PancakeExchangeSettings `json:"exchange"`
	WiseToken  string                           `json:"wise_token"`
	MerchantID string                           `json:"merchant_id"`
	PrivateKey string                           `json:"private_key"`
	ReturnURL  string                           `json:"return_url"`
	StoreID    string                           `json:"store_id"`
	ProductID  string                           `json:"product_id"`
}

type createWaffoPancakePairRequest struct {
	MerchantID string  `json:"merchant_id"`
	PrivateKey string  `json:"private_key"`
	ReturnURL  string  `json:"return_url"`
	StoreID    *string `json:"store_id"`
}

// SaveWaffoPancake persists credentials, binding and pricing together.
// Catalog / pair endpoints are transient — only this one writes the OptionMap.
func SaveWaffoPancake(c *gin.Context) {
	var req saveWaffoPancakeRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		paymentError(c, common.NewMessage("Invalid parameters"))
		return
	}
	if err := service.SaveWaffoPancakeConfig(
		c.Request.Context(),
		req.MerchantID,
		req.PrivateKey,
		req.ReturnURL,
		req.StoreID,
		req.ProductID,
		req.Exchange,
		req.WiseToken,
	); err != nil {
		if message, ok := errors.AsType[*common.Message](err); ok {
			paymentError(c, message)
			return
		}
		logger.LogError(c.Request.Context(), common.LogText(
			"Waffo Pancake failed to save config store_id=%q product_id=%q",
			req.StoreID, req.ProductID,
		))
		paymentError(c, common.NewMessage("Failed to save configuration"))
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"message": "success",
		"data": gin.H{
			"product_id": setting.WaffoPancakeProductID,
			"store_id":   setting.WaffoPancakeStoreID,
		},
	})
}

// resolveWaffoPancakeAdminCreds prefers body creds (typed-but-not-yet-saved
// values, for verification) and falls back to persisted creds when the body
// is blank (so returning admins don't have to re-paste the private key,
// which is stripped from GET /api/option/).
func resolveWaffoPancakeAdminCreds(bodyMerchantID, bodyPrivateKey string) (string, string) {
	m := strings.TrimSpace(bodyMerchantID)
	k := strings.TrimSpace(bodyPrivateKey)
	if m == "" && k == "" {
		return setting.WaffoPancakeMerchantID, setting.WaffoPancakePrivateKey
	}
	return m, k
}

// CreateWaffoPancakePair creates a wallet product, creating the store too
// only when the caller did not select one. Saving the binding is separate.
func CreateWaffoPancakePair(c *gin.Context) {
	var req createWaffoPancakePairRequest
	if c.Request.ContentLength > 0 {
		if err := c.ShouldBindJSON(&req); err != nil {
			paymentError(c, common.NewMessage("Invalid parameters"))
			return
		}
	}
	merchantID, privateKey := resolveWaffoPancakeAdminCreds(req.MerchantID, req.PrivateKey)
	if merchantID == "" || privateKey == "" {
		paymentError(c, common.NewMessage("Waffo Pancake credentials are not configured"))
		return
	}
	result, err := service.CreateWaffoPancakePrimaryPair(
		c.Request.Context(), merchantID, privateKey, req.ReturnURL, req.StoreID,
	)
	if err != nil {
		orphan := result != nil && result.OrphanStore
		logger.LogError(c.Request.Context(), common.LogText(
			"Waffo Pancake failed to create store and product orphan_store=%t store_id=%q error=%q",
			orphan, func() string {
				if result == nil {
					return ""
				}
				return result.StoreID
			}(), err.Error(),
		))
		data := gin.H{"error": common.PublicError(err).Error()}
		if orphan {
			data["store_id"] = result.StoreID
			data["store_name"] = result.StoreName
			data["orphan_store"] = true
		}
		c.JSON(http.StatusOK, gin.H{"message": "error", "data": data})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"message": "success",
		"data": gin.H{
			"store_id":     result.StoreID,
			"store_name":   result.StoreName,
			"product_id":   result.ProductID,
			"product_name": result.ProductName,
		},
	})
}

// ListWaffoPancakeCatalog returns the merchant's Stores + OnetimeProducts.
// Doubles as a credential probe (a successful 200 proves the resolved creds
// authenticate). See resolveWaffoPancakeAdminCreds for credential resolution.
func ListWaffoPancakeCatalog(c *gin.Context) {
	// Older consoles send a GET. New consoles keep credentials out of URLs.
	merchantID, privateKey := c.Query("merchant_id"), c.Query("private_key")
	if c.Request.Method == http.MethodPost {
		var req struct {
			MerchantID string `json:"merchant_id"`
			PrivateKey string `json:"private_key"`
		}
		if err := c.ShouldBindJSON(&req); err != nil {
			paymentError(c, common.NewMessage("Invalid request"))
			return
		}
		merchantID, privateKey = req.MerchantID, req.PrivateKey
	}
	merchantID, privateKey = resolveWaffoPancakeAdminCreds(strings.TrimSpace(merchantID), strings.TrimSpace(privateKey))
	if merchantID == "" || privateKey == "" {
		paymentError(c, common.NewMessage("Waffo Pancake credentials are not configured"))
		return
	}
	catalog, err := service.ListWaffoPancakeCatalog(c.Request.Context(), merchantID, privateKey)
	if err != nil {
		logger.LogError(c.Request.Context(), common.LogText(
			"Waffo Pancake failed to fetch store and product catalog error=%q", err.Error(),
		))
		paymentError(c, common.NewMessage("Failed to fetch the catalog"))
		return
	}
	c.JSON(http.StatusOK, gin.H{"message": "success", "data": catalog})
}

type createWaffoPancakeSubscriptionProductRequest struct {
	Name   string `json:"name"`
	Amount string `json:"amount"`
}

// CreateWaffoPancakeSubscriptionProduct mints an OnetimeProduct (not
// SubscriptionProduct — see service.CreateWaffoPancakeProductForPlan)
// sized to a plan's `name` + `amount`, using persisted Pancake credentials
// + StoreID. Reads from the form, not the plan row, so newly-typed unsaved
// plans can mint a product too.
func CreateWaffoPancakeSubscriptionProduct(c *gin.Context) {
	var req createWaffoPancakeSubscriptionProductRequest
	if c.Request.ContentLength > 0 {
		if err := c.ShouldBindJSON(&req); err != nil {
			paymentError(c, common.NewMessage("Invalid parameters"))
			return
		}
	}
	if strings.TrimSpace(req.Name) == "" {
		paymentError(c, common.NewMessage("Plan name cannot be empty"))
		return
	}
	if strings.TrimSpace(req.Amount) == "" {
		paymentError(c, common.NewMessage("Plan price cannot be empty"))
		return
	}
	merchantID, privateKey := resolveWaffoPancakeAdminCreds("", "")
	storeID := strings.TrimSpace(setting.WaffoPancakeStoreID)
	if merchantID == "" || privateKey == "" || storeID == "" {
		paymentError(c, common.NewMessage("Waffo Pancake is not fully configured. Complete the gateway binding in payment settings first."))
		return
	}
	productID, err := service.CreateWaffoPancakeProductForPlan(
		c.Request.Context(),
		merchantID,
		privateKey,
		storeID,
		req.Name,
		req.Amount,
		setting.WaffoPancakeReturnURL,
	)
	if err != nil {
		logger.LogError(c.Request.Context(), common.LogText(
			"Waffo Pancake failed to create plan product store_id=%q name=%q amount=%q error=%q",
			storeID, req.Name, req.Amount, err.Error(),
		))
		paymentError(c, common.NewMessage("Failed to create the plan product"))
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"message": "success",
		"data": gin.H{
			"product_id":   productID,
			"product_name": req.Name,
			"store_id":     storeID,
		},
	})
}

// ListWaffoPancakeSubscriptionProductOptions returns the OnetimeProducts
// in the saved Pancake store, for the subscription-plan dropdown. The name
// reflects new-api's plan concept; under the hood it's still OnetimeProducts.
func ListWaffoPancakeSubscriptionProductOptions(c *gin.Context) {
	merchantID, privateKey := resolveWaffoPancakeAdminCreds("", "")
	storeID := strings.TrimSpace(setting.WaffoPancakeStoreID)
	if merchantID == "" || privateKey == "" || storeID == "" {
		paymentError(c, common.NewMessage("Waffo Pancake is not fully configured. Complete the gateway binding in payment settings first."))
		return
	}
	catalog, err := service.ListWaffoPancakeCatalog(c.Request.Context(), merchantID, privateKey)
	if err != nil {
		logger.LogError(c.Request.Context(), common.LogText(
			"Waffo Pancake failed to fetch subscription product list store_id=%q error=%q", storeID, err.Error(),
		))
		paymentError(c, common.NewMessage("Failed to fetch the product list"))
		return
	}
	products := []service.WaffoPancakeCatalogProduct{}
	for _, store := range catalog.Stores {
		if store.ID == storeID {
			products = store.OnetimeProducts
			break
		}
	}
	c.JSON(http.StatusOK, gin.H{
		"message": "success",
		"data": gin.H{
			"store_id": storeID,
			"products": products,
		},
	})
}

func getWaffoPancakeBuyerIdentity(user *model.User) string {
	if user == nil {
		return ""
	}
	return service.WaffoPancakeBuyerIdentityFromUserID(user.Id)
}

func RequestWaffoPancakePay(c *gin.Context) {
	if !isWaffoPancakeTopUpEnabled() {
		paymentError(c, common.NewMessage("Waffo Pancake configuration is incomplete"))
		return
	}

	var req WaffoPancakePayRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		paymentError(c, common.NewMessage("Invalid parameters"))
		return
	}
	cfg, err := service.PancakeSettings()
	if err != nil {
		paymentError(c, common.NewMessage("Waffo Pancake configuration is incomplete"))
		return
	}
	id := c.GetInt("id")
	q, confirmation, err := userPancakeQuote(c.Request.Context(), id, req, cfg, true)
	if err != nil {
		paymentError(c, err)
		return
	}
	if cfg.Enabled && !hmac.Equal([]byte(req.Confirmation), []byte(confirmation)) {
		c.JSON(http.StatusOK, gin.H{"message": "error", "message_key": "Payment quote changed. Please confirm again.", "data": gin.H{"quote": q, "confirmation": confirmation}})
		return
	}
	user, err := model.GetUserById(id, false)
	if err != nil || user == nil {
		paymentError(c, common.NewMessage("User does not exist"))
		return
	}
	money, err := decimal.NewFromString(q.Price)
	if err != nil {
		paymentError(c, common.NewMessage("Invalid top-up amount"))
		return
	}
	if req.InlineQR || req.CheckoutMethod != "" || req.BillingCountry != "" {
		eligible := (q.Currency == "CNY" || q.Currency == "USD") && req.BillingCountry == "CN"
		switch req.CheckoutMethod {
		case "wechat":
			limit := int64(420)
			if q.Currency == "CNY" {
				limit = 3000
			}
			eligible = eligible && money.LessThanOrEqual(decimal.NewFromInt(limit))
		case "alipay":
			eligible = eligible && (q.Currency != "CNY" || money.LessThanOrEqual(decimal.NewFromInt(300000)))
		default:
			eligible = false
		}
		if !eligible {
			paymentError(c, common.NewMessage("Invalid parameters"))
			return
		}
	}
	email := strings.TrimSpace(getWaffoPancakeBuyerEmail(user))
	if addr, err := mail.ParseAddress(email); err != nil || addr.Address != email || len(email) > 64 {
		email = ""
	}
	// A hosted checkout would show the merchant's fallback address to the buyer.
	useFallback := req.InlineQR && email == ""
	if useFallback {
		email = cfg.FallbackEmail
		if cfg.FallbackEmailUseID {
			_, domain, _ := strings.Cut(email, "@")
			email = fmt.Sprintf("%d@%s", user.Id, domain)
		}
		if email == "" || len(email) > 64 {
			paymentError(c, common.NewMessage("Bind an email address or choose another payment method."))
			return
		}
	}
	now := time.Now()
	amount := normalizeWaffoPancakeTopUpAmount(req.Amount)
	if cfg.Enabled {
		// Legacy readers have only an integer face value. Settlement uses the exact snapshot.
		credit, _ := decimal.NewFromString(q.Credit)
		amount = credit.IntPart()
	}

	tradeNo := fmt.Sprintf("WAFFO_PANCAKE-%d-%d-%s", id, time.Now().UnixMilli(), randstr.String(6))
	topUp := &model.TopUp{
		UserId:          id,
		Amount:          amount,
		Money:           money.InexactFloat64(),
		Pancake:         q,
		ExpiresAt:       now.Add(30 * time.Minute).Unix(),
		TradeNo:         tradeNo,
		PaymentMethod:   model.PaymentMethodWaffoPancake,
		PaymentProvider: model.PaymentProviderWaffoPancake,
		CreateTime:      now.Unix(),
		Status:          common.TopUpStatusPending,
	}
	if err := topUp.Insert(); err != nil {
		logger.LogError(c.Request.Context(), common.LogText("Waffo Pancake failed to create top-up order user_id=%d trade_no=%s amount=%d error=%q", id, tradeNo, req.Amount, err.Error()))
		paymentError(c, common.NewMessage("Failed to create order"))
		return
	}

	expiresInSeconds := 30 * 60
	returnURL := strings.TrimSpace(setting.WaffoPancakeReturnURL)
	if returnURL == "" {
		returnURL = paymentReturnPath("/wallet")
	}
	session, err := service.CreateWaffoPancakeCheckoutSession(c.Request.Context(), &service.WaffoPancakeCreateSessionParams{
		ProductID:     q.ProductID,
		Currency:      q.Currency,
		BuyerIdentity: getWaffoPancakeBuyerIdentity(user),
		PriceSnapshot: &service.WaffoPancakePriceSnapshot{
			Amount:      q.Price,
			TaxCategory: "saas",
		},
		BuyerEmail:              email,
		CheckoutMethod:          req.CheckoutMethod,
		SuccessURL:              returnURL,
		ExpiresInSeconds:        &expiresInSeconds,
		OrderMerchantExternalID: tradeNo,
	})
	if err != nil {
		logger.LogError(c.Request.Context(), common.LogText("Waffo Pancake failed to create checkout session user_id=%d trade_no=%s error=%q", id, tradeNo, "checkout failed"))
		updates := map[string]any{"pancake_review": "checkout_unknown"}
		if errors.Is(err, service.ErrPancakeRejected) {
			updates = map[string]any{"status": common.TopUpStatusFailed}
		}
		if writeErr := model.DB.Model(&model.TopUp{}).Where("trade_no = ? AND status = ? AND pancake_payment IS NULL", tradeNo, common.TopUpStatusPending).Updates(updates).Error; writeErr != nil {
			logger.LogError(c.Request.Context(), "Failed to persist Pancake checkout state "+tradeNo)
		}
		paymentError(c, common.NewMessage("Failed to start payment"))
		return
	}
	if expiry, err := time.Parse(time.RFC3339, session.ExpiresAt); err == nil {
		topUp.ExpiresAt = min(topUp.ExpiresAt, expiry.Unix())
	}
	result := model.DB.Model(&model.TopUp{}).Where("trade_no = ? AND status = ?", tradeNo, common.TopUpStatusPending).Updates(map[string]any{"pancake_session": session.SessionID, "expires_at": topUp.ExpiresAt})
	if result.Error != nil || result.RowsAffected != 1 || topUp.ExpiresAt <= time.Now().Unix() {
		paymentError(c, common.NewMessage("Failed to start payment"))
		return
	}

	data := gin.H{
		"expires_at": time.Unix(topUp.ExpiresAt, 0).UTC().Format(time.RFC3339),
		"order_id":   tradeNo,
	}
	if !useFallback {
		data["session_id"] = session.SessionID
	}
	if req.CheckoutMethod == "" {
		// Keep the existing API contract for clients using the hosted checkout.
		data["token"], data["token_expires_at"] = session.Token, session.TokenExpiresAt
	} else {
		// Persist the session before handing the order to the payment provider.
		session.CheckoutURL = session.PersonalCheckoutURL(c.Request.Context(), q.Environment, tradeNo)
	}
	if req.InlineQR {
		code, err := service.PancakePaymentCode(c.Request.Context(), session.CheckoutURL, q.Environment, req.CheckoutMethod)
		if err == nil && useFallback {
			// Never forward a payment link that echoes the private billing address.
			decoded, decodeErr := url.PathUnescape(code.Value)
			if decodeErr != nil || strings.Contains(strings.ToLower(decoded), strings.ToLower(email)) {
				code = nil
			}
		}
		if err != nil || code == nil {
			// An order can already exist. Never expose the hosted URL or create a replacement.
			data["checkout_pending"] = true
		} else {
			data["payment_code"] = code.Value
			data["qr_expires_at"] = min(topUp.ExpiresAt, code.ExpiresAt.Unix())
		}
	} else if session.CheckoutURL == "" {
		data["checkout_pending"] = true
	} else {
		data["checkout_url"] = session.CheckoutURL
	}
	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusOK, gin.H{"message": "success", "data": data})
}

func WaffoPancakeWebhook(c *gin.Context) {
	if !isWaffoPancakeWebhookEnabled() {
		logger.LogWarn(c.Request.Context(), common.LogText("Waffo Pancake webhook rejected reason=webhook_disabled path=%q client_ip=%s", c.Request.RequestURI, c.ClientIP()))
		c.String(http.StatusForbidden, "webhook disabled")
		return
	}

	// :env splits test vs prod traffic at the routing layer — operator
	// registers each URL in the matching webhook slot in Pancake's dashboard.
	// We then enforce event.mode == expectedEnv to catch mis-registrations.
	expectedEnv := strings.TrimSpace(c.Param("env"))
	if expectedEnv != "test" && expectedEnv != "prod" {
		logger.LogWarn(c.Request.Context(), common.LogText(
			"Waffo Pancake webhook invalid env path segment env=%q path=%q client_ip=%s",
			expectedEnv, c.Request.RequestURI, c.ClientIP(),
		))
		c.String(http.StatusNotFound, "unknown env")
		return
	}

	bodyBytes, err := io.ReadAll(http.MaxBytesReader(c.Writer, c.Request.Body, 1<<20))
	if err != nil {
		logger.LogError(c.Request.Context(), common.LogText("Waffo Pancake webhook failed to read request body path=%q client_ip=%s error=%q", c.Request.RequestURI, c.ClientIP(), err.Error()))
		c.String(http.StatusBadRequest, "bad request")
		return
	}

	signature := c.GetHeader("X-Waffo-Signature")
	logger.LogInfo(c.Request.Context(), "Waffo Pancake webhook received")

	event, err := service.VerifyConfiguredWaffoPancakeWebhook(string(bodyBytes), signature)
	if err != nil {
		logger.LogWarn(c.Request.Context(), "Waffo Pancake webhook signature verification failed")
		c.String(http.StatusUnauthorized, "invalid signature")
		return
	}

	if !strings.EqualFold(strings.TrimSpace(event.Mode), expectedEnv) {
		logger.LogError(c.Request.Context(), common.LogText(
			"Waffo Pancake webhook env mismatch expected=%q actual_mode=%q event_id=%s order_id=%s client_ip=%s",
			expectedEnv, event.Mode, event.ID, event.Data.OrderID, c.ClientIP(),
		))
		c.String(http.StatusOK, "OK")
		return
	}

	logger.LogInfo(c.Request.Context(), common.LogText("Waffo Pancake webhook signature verified event_type=%s event_id=%s order_id=%s client_ip=%s", event.NormalizedEventType(), event.ID, event.Data.OrderID, c.ClientIP()))
	if event.NormalizedEventType() != "order.completed" {
		c.String(http.StatusOK, "OK")
		return
	}

	// Dispatch by trade_no prefix. OrderMerchantExternalID = our trade_no;
	// OrderID is Pancake's internal ORD_* (logs only).
	rawTradeNo := strings.TrimSpace(event.Data.OrderMerchantExternalID)
	isSubscription := strings.HasPrefix(rawTradeNo, "WAFFO_PANCAKE_SUB-")

	if isSubscription {
		tradeNo, err := service.ResolveWaffoPancakeSubscriptionTradeNo(event)
		if err != nil {
			logger.LogError(c.Request.Context(), common.LogText(
				"Waffo Pancake webhook failed to resolve subscription order event_id=%s order_id=%s buyer_identity=%q client_ip=%s error=%q",
				event.ID, event.Data.OrderID, "[redacted]", c.ClientIP(), "verification failed",
			))
			c.String(http.StatusOK, "OK")
			return
		}
		LockOrder(tradeNo)
		defer UnlockOrder(tradeNo)
		if err := model.CompleteSubscriptionOrder(tradeNo, string(bodyBytes), model.PaymentProviderWaffoPancake, ""); err != nil {
			logger.LogError(c.Request.Context(), common.LogText("Waffo Pancake subscription completion failed trade_no=%s event_id=%s order_id=%s client_ip=%s error=%q", tradeNo, event.ID, event.Data.OrderID, c.ClientIP(), err.Error()))
			c.String(http.StatusInternalServerError, "retry")
			return
		}
		logger.LogInfo(c.Request.Context(), common.LogText("Waffo Pancake subscription completed trade_no=%s event_id=%s order_id=%s client_ip=%s", tradeNo, event.ID, event.Data.OrderID, c.ClientIP()))
		c.String(http.StatusOK, "OK")
		return
	}

	tradeNo, err := service.VerifyPancakePayment(c.Request.Context(), event)
	if err != nil {
		if errors.Is(err, service.ErrPancakeUnverified) {
			logger.LogWarn(c.Request.Context(), "Waffo Pancake payment not verified")
			c.String(http.StatusOK, "OK")
			return
		}
		logger.LogError(c.Request.Context(), "Waffo Pancake payment verification unavailable")
		c.String(http.StatusInternalServerError, "retry")
		return
	}
	if tradeNo == "" {
		c.String(http.StatusOK, "OK")
		return
	}
	LockOrder(tradeNo)
	defer UnlockOrder(tradeNo)

	if err := model.RechargeWaffoPancake(tradeNo); err != nil {
		logger.LogError(c.Request.Context(), common.LogText("Waffo Pancake top-up processing failed trade_no=%s event_id=%s order_id=%s client_ip=%s error=%q", tradeNo, event.ID, event.Data.OrderID, c.ClientIP(), err.Error()))
		c.String(http.StatusInternalServerError, "retry")
		return
	}

	logger.LogInfo(c.Request.Context(), common.LogText("Waffo Pancake top-up succeeded trade_no=%s event_id=%s order_id=%s client_ip=%s", tradeNo, event.ID, event.Data.OrderID, c.ClientIP()))
	c.String(http.StatusOK, "OK")
}
