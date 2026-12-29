package service

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/logger"
	"github.com/QuantumNous/new-api/model"
	"github.com/QuantumNous/new-api/setting"
	pancake "github.com/waffo-com/waffo-pancake-sdk-go"
)

// WaffoPancakePriceSnapshot is the per-session price override sent with checkout.
type WaffoPancakePriceSnapshot struct {
	Amount      string
	TaxCategory string
}

// WaffoPancakeCreateSessionParams is the input to CreateWaffoPancakeCheckoutSession.
// BuyerIdentity must be stable per user (see WaffoPancakeBuyerIdentityFromUserID).
// OrderMerchantExternalID = our trade_no; Pancake echoes it back in webhooks.
type WaffoPancakeCreateSessionParams struct {
	Currency                string
	ProductID               string
	BuyerIdentity           string
	PriceSnapshot           *WaffoPancakePriceSnapshot
	BuyerEmail              string
	CheckoutMethod          string
	SuccessURL              string
	ExpiresInSeconds        *int
	OrderMerchantExternalID string
}

// WaffoPancakeCheckoutSession is the response of CreateWaffoPancakeCheckoutSession.
// CheckoutURL already carries the `#token=...` fragment; Token / TokenExpiresAt
// are exposed separately for self-service flows driven from new-api's own UI.
type WaffoPancakeCheckoutSession struct {
	SessionID      string
	CheckoutURL    string
	ExpiresAt      string
	OrderID        string
	Token          string
	TokenExpiresAt string
	buyerEmail     *string
	billingDetail  *pancake.BillingDetail
}

// WaffoPancakeWebhookEvent mirrors the SDK's WebhookEvent shape using plain
// strings so controllers don't have to import the SDK package.
type WaffoPancakeWebhookEvent struct {
	ID        string
	Timestamp string
	EventType string
	EventID   string
	StoreID   string
	Mode      string
	Data      WaffoPancakeWebhookData
}

type WaffoPancakeWebhookData struct {
	OrderStatus      string
	PaymentID        string
	PaymentStatus    string
	PaymentTimestamp string
	ChargedAmount    string
	Subtotal         string
	Total            string
	// OrderID = Pancake ORD_* (logs); OrderMerchantExternalID = our trade_no (lookup).
	OrderID                       string
	OrderMerchantExternalID       string
	BuyerEmail                    string
	Currency                      string
	Amount                        string
	TaxAmount                     string
	ProductName                   string
	MerchantProvidedBuyerIdentity string
}

// NormalizedEventType returns the event type or empty string for a nil event.
func (e *WaffoPancakeWebhookEvent) NormalizedEventType() string {
	if e == nil {
		return ""
	}
	return e.EventType
}

// newWaffoPancakeClient builds an SDK client from persisted settings. The
// runtime checkout / webhook paths use this; configuration endpoints use
// newWaffoPancakeClientFromCreds so the operator can verify typed-but-not-
// yet-saved credentials.
func newWaffoPancakeClient() (*pancake.Client, error) {
	return pancake.New(pancake.Config{
		MerchantID: setting.WaffoPancakeMerchantID,
		PrivateKey: setting.WaffoPancakePrivateKey,
	})
}

func newWaffoPancakeClientFromCreds(merchantID, privateKey string) (*pancake.Client, error) {
	if strings.TrimSpace(merchantID) == "" || strings.TrimSpace(privateKey) == "" {
		return nil, fmt.Errorf("merchant id and private key are required")
	}
	return pancake.New(pancake.Config{
		MerchantID: merchantID,
		PrivateKey: privateKey,
	})
}

var ErrPancakeRejected = errors.New("Pancake rejected the checkout request")

// CreateWaffoPancakeCheckoutSession creates an Authenticated-mode checkout
// session: the order is bound to BuyerIdentity (stable per user) so it stays
// attributable even if the buyer edits the email on Waffo's checkout form.
func CreateWaffoPancakeCheckoutSession(ctx context.Context, params *WaffoPancakeCreateSessionParams) (*WaffoPancakeCheckoutSession, error) {
	if params == nil {
		return nil, fmt.Errorf("missing checkout params")
	}
	if strings.TrimSpace(params.BuyerIdentity) == "" {
		return nil, fmt.Errorf("missing buyer identity")
	}
	if strings.TrimSpace(params.OrderMerchantExternalID) == "" {
		return nil, fmt.Errorf("missing order merchant external id")
	}
	if strings.TrimSpace(setting.WaffoPancakeStoreID) == "" {
		return nil, fmt.Errorf("missing Waffo Pancake store id")
	}
	client, err := newWaffoPancakeClient()
	if err != nil {
		return nil, fmt.Errorf("build Waffo Pancake client: %w", err)
	}

	currency := params.Currency
	if currency == "" {
		currency = "USD"
	}
	sdkParams := pancake.AuthenticatedCheckoutParams{
		CreateCheckoutSessionParams: pancake.CreateCheckoutSessionParams{
			ProductID:               params.ProductID,
			Currency:                currency,
			BuyerEmail:              optionalString(params.BuyerEmail),
			ExpiresInSeconds:        params.ExpiresInSeconds,
			OrderMerchantExternalID: optionalString(params.OrderMerchantExternalID),
		},
		BuyerIdentity: params.BuyerIdentity,
	}
	if params.PriceSnapshot != nil {
		sdkParams.PriceSnapshot = &pancake.PriceSnapshot{
			Amount:      params.PriceSnapshot.Amount,
			TaxCategory: pancake.TaxCategory(params.PriceSnapshot.TaxCategory),
		}
	}

	// Pancake's payment page rejects relative and HTTP return URLs.
	if u, err := url.Parse(params.SuccessURL); err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil {
		sdkParams.SuccessURL = &params.SuccessURL
	}
	if params.CheckoutMethod != "" {
		sdkParams.IncludePaymentMethods = []pancake.PaymentMethod{pancake.PaymentMethod(params.CheckoutMethod)}
		// The wallet requires confirmation of mainland personal billing for these methods.
		sdkParams.BillingDetail = &pancake.BillingDetail{Country: "CN", IsBusiness: false}
	}
	session, err := client.Checkout.Authenticated.Create(ctx, sdkParams)
	if err != nil {
		var rejection *pancake.Error
		if errors.As(err, &rejection) && rejection.Status >= 400 && rejection.Status < 500 && rejection.Status != 408 && rejection.Status != 429 {
			return nil, fmt.Errorf("%w: %w", ErrPancakeRejected, err)
		}
		return nil, err
	}
	if session == nil || strings.TrimSpace(session.CheckoutURL) == "" || strings.TrimSpace(session.SessionID) == "" {
		return nil, fmt.Errorf("Waffo Pancake returned empty checkout session")
	}
	return &WaffoPancakeCheckoutSession{
		SessionID:      session.SessionID,
		CheckoutURL:    session.CheckoutURL,
		ExpiresAt:      session.ExpiresAt,
		Token:          session.Token,
		TokenExpiresAt: session.TokenExpiresAt,
		buyerEmail:     sdkParams.BuyerEmail,
		billingDetail:  sdkParams.BillingDetail,
	}, nil
}

// PersonalCheckoutURL submits the confirmed mainland China billing details with
// the buyer's own session. An empty URL means the order may already exist.
func (s *WaffoPancakeCheckoutSession) PersonalCheckoutURL(ctx context.Context, environment, tradeNo string) string {
	if s.buyerEmail == nil || s.billingDetail == nil {
		return s.CheckoutURL
	}
	expires, err := time.Parse(time.RFC3339, s.TokenExpiresAt)
	if err != nil || !expires.After(time.Now()) || s.Token == "" || (environment != "prod" && environment != "test") {
		return s.CheckoutURL
	}
	// The SDK issues the buyer token but has no create-order method.
	body, err := common.Marshal(map[string]any{
		"checkoutSessionId": s.SessionID,
		"language":          "zh-Hans",
		"userTerminal":      "web",
		"buyerEmail":        s.buyerEmail,
		"billingDetail":     s.billingDetail,
	})
	if err != nil {
		return s.CheckoutURL
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, pancake.DefaultBaseURL+"/v1/actions/onetime-order/create-order", bytes.NewReader(body))
	if err != nil {
		return s.CheckoutURL
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+s.Token)
	req.Header.Set("X-Environment", environment)
	req.Header.Set("X-Idempotency-Key", tradeNo)
	client := http.Client{
		Transport:     http.DefaultClient.Transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	res, err := client.Do(req)
	if err != nil {
		return ""
	}
	defer res.Body.Close()
	switch res.StatusCode {
	case http.StatusBadRequest, http.StatusUnprocessableEntity, http.StatusNotFound, http.StatusForbidden, http.StatusUnauthorized:
		logger.LogWarn(ctx, common.LogText("Waffo Pancake direct checkout declined trade_no=%s status=%d", tradeNo, res.StatusCode))
		return s.CheckoutURL
	}
	var result struct {
		Data struct {
			CheckoutURL string `json:"checkoutUrl"`
		} `json:"data"`
		Errors []any `json:"errors"`
	}
	if res.StatusCode < 200 || res.StatusCode >= 300 || common.DecodeJson(io.LimitReader(res.Body, 1<<20), &result) != nil || len(result.Errors) != 0 {
		return ""
	}
	host := "cashier.waffo.com"
	if environment == "test" {
		host = "cashier-sandbox.waffo.com"
	}
	u, err := url.Parse(result.Data.CheckoutURL)
	if err != nil || u.Scheme != "https" || u.Host != host || u.User != nil {
		return ""
	}
	return result.Data.CheckoutURL
}

func optionalString(s string) *string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	v := s
	return &v
}

// WaffoPancakeBuyerIdentityFromUserID renders the canonical buyer identity
// for checkout. Webhook handlers compare against the value rendered here to
// reject identity mismatches, so both call sites must use this function.
func WaffoPancakeBuyerIdentityFromUserID(userID int) string {
	return fmt.Sprintf("new-api-user-%d", userID)
}

// VerifyConfiguredWaffoPancakeWebhook verifies the signature header. The SDK
// picks the matching test / prod public key from the payload's `mode` field.
func VerifyConfiguredWaffoPancakeWebhook(payload string, signatureHeader string) (*WaffoPancakeWebhookEvent, error) {
	return verifyPancakeWebhook(payload, signatureHeader, nil)
}

func verifyPancakeWebhook(payload, signatureHeader string, options *pancake.VerifyWebhookOptions) (*WaffoPancakeWebhookEvent, error) {
	// These fields were introduced after the pinned SDK's WebhookEventData.
	type paymentData struct {
		pancake.WebhookEventData
		PaymentTimestamp string                                       `json:"paymentTimestamp"`
		ChargedAmount    string                                       `json:"chargedAmount"`
		ListPrice        *struct{ Subtotal, Total, TaxAmount string } `json:"listPrice"`
	}
	evt, err := pancake.VerifyWebhookTyped[paymentData](payload, signatureHeader, options)
	if err != nil {
		return nil, err
	}
	// Wallet payments are matched to the store captured on the order, even after rebinding.
	if evt.StoreID == "" {
		return nil, fmt.Errorf("missing Waffo Pancake webhook store")
	}
	identity := ""
	if evt.Data.MerchantProvidedBuyerIdentity != nil {
		identity = *evt.Data.MerchantProvidedBuyerIdentity
	}
	externalID := ""
	if evt.Data.OrderMerchantExternalID != nil {
		externalID = *evt.Data.OrderMerchantExternalID
	}
	value := func(v *string) string {
		if v == nil {
			return ""
		}
		return *v
	}
	subtotal, total, tax := value(evt.Data.Subtotal), value(evt.Data.Total), evt.Data.TaxAmount
	if p := evt.Data.ListPrice; p != nil {
		subtotal, total, tax = p.Subtotal, p.Total, p.TaxAmount
	}
	return &WaffoPancakeWebhookEvent{
		ID:        evt.ID,
		Timestamp: evt.Timestamp,
		EventType: evt.EventType,
		EventID:   evt.EventID,
		StoreID:   evt.StoreID,
		Mode:      string(evt.Mode),
		Data: WaffoPancakeWebhookData{
			OrderID:                 evt.Data.OrderID,
			OrderMerchantExternalID: externalID,
			BuyerEmail:              evt.Data.BuyerEmail,
			Currency:                evt.Data.Currency,
			Amount:                  evt.Data.Amount,
			TaxAmount:               tax,
			Subtotal:                subtotal, Total: total,
			PaymentTimestamp: evt.Data.PaymentTimestamp, ChargedAmount: evt.Data.ChargedAmount,
			OrderStatus: value(evt.Data.OrderStatus), PaymentStatus: value(evt.Data.PaymentStatus), PaymentID: value(evt.Data.PaymentID),
			ProductName:                   evt.Data.ProductName,
			MerchantProvidedBuyerIdentity: identity,
		},
	}, nil
}

// ErrPancakeUnverified marks an invalid or mismatched payment that must not be retried as a database outage.
var ErrPancakeUnverified = errors.New("payment verification required")

// ResolveWaffoPancakeSubscriptionTradeNo verifies the current store and subscription buyer.
func ResolveWaffoPancakeSubscriptionTradeNo(event *WaffoPancakeWebhookEvent) (string, error) {
	if event == nil || event.StoreID == "" || event.StoreID != strings.TrimSpace(setting.WaffoPancakeStoreID) {
		return "", fmt.Errorf("Waffo Pancake webhook store mismatch")
	}
	tradeNo := strings.TrimSpace(event.Data.OrderMerchantExternalID)
	if tradeNo == "" {
		return "", fmt.Errorf("missing webhook orderMerchantExternalId")
	}
	order := model.GetSubscriptionOrderByTradeNo(tradeNo)
	if order == nil || order.PaymentProvider != model.PaymentProviderWaffoPancake {
		return "", fmt.Errorf("waffo pancake subscription order not found for tradeNo=%s", tradeNo)
	}
	expectedIdentity := WaffoPancakeBuyerIdentityFromUserID(order.UserId)
	actualIdentity := strings.TrimSpace(event.Data.MerchantProvidedBuyerIdentity)
	if actualIdentity != expectedIdentity {
		return "", fmt.Errorf(
			"waffo pancake buyer identity mismatch for subscription tradeNo=%s: expected=%q actual=%q",
			tradeNo,
			expectedIdentity,
			actualIdentity,
		)
	}
	return tradeNo, nil
}

// Deterministic default names for "+ Create": stable bodies mean stable
// X-Idempotency-Key, which lets Pancake dedupe retries server-side.
const (
	defaultWaffoPancakeStoreName   = "new-api-store"
	defaultWaffoPancakeProductName = "new-api-charge-product"
)

// CreateWaffoPancakePrimaryStore creates a Pancake Store using in-flight
// (not-yet-persisted) credentials and returns the new store ID.
func CreateWaffoPancakePrimaryStore(ctx context.Context, merchantID, privateKey string) (string, error) {
	client, err := newWaffoPancakeClientFromCreds(merchantID, privateKey)
	if err != nil {
		return "", err
	}
	storeRes, err := client.Stores.Create(ctx, pancake.CreateStoreParams{
		Name: defaultWaffoPancakeStoreName,
	})
	if err != nil {
		return "", fmt.Errorf("create Waffo Pancake store: %w", err)
	}
	return storeRes.Store.ID, nil
}

var pancakeProductID = regexp.MustCompile(`^PROD_[0-9A-Za-z]{22}$`)

// Create writes to the API key's environment. Publish would promote a test
// version to production, even when the operator only intended to test.
func createWaffoPancakeOnetimeProduct(ctx context.Context, merchantID, privateKey string, params pancake.CreateOnetimeProductParams) (string, error) {
	client, err := newWaffoPancakeClientFromCreds(merchantID, privateKey)
	if err != nil {
		return "", err
	}
	res, err := client.OnetimeProducts.Create(ctx, params)
	if err != nil {
		return "", fmt.Errorf("create Waffo Pancake product: %w", err)
	}
	product := res.Product
	if !pancakeProductID.MatchString(product.ID) || product.StoreID != params.StoreID {
		return "", fmt.Errorf("Waffo Pancake returned an invalid product or store ID")
	}
	if product.Status != pancake.ProductVersionStatusActive {
		return "", fmt.Errorf("Waffo Pancake product %s is not active in the current environment", product.ID)
	}
	return product.ID, nil
}

// CreateWaffoPancakeProductForPlan mints a Pancake
// OnetimeProduct priced at `amount` USD, used as a subscription plan's
// SubscriptionPlan.WaffoPancakeProductId.
//
// OnetimeProduct (not SubscriptionProduct) because new-api has no renewal-
// event handling; Pancake auto-renewing without new-api extending user
// access would be a UX divergence. Revisit if renewal handling is added.
func CreateWaffoPancakeProductForPlan(ctx context.Context, merchantID, privateKey, storeID, name, amount, returnURL string) (string, error) {
	storeID = strings.TrimSpace(storeID)
	if storeID == "" {
		return "", fmt.Errorf("store id is required to create a product")
	}
	name = strings.TrimSpace(name)
	if name == "" {
		return "", fmt.Errorf("plan name is required")
	}
	amount = strings.TrimSpace(amount)
	if amount == "" {
		return "", fmt.Errorf("plan price is required")
	}
	return createWaffoPancakeOnetimeProduct(ctx, merchantID, privateKey, pancake.CreateOnetimeProductParams{
		StoreID: storeID,
		Name:    name,
		Prices: pancake.Prices{
			"USD": {
				Amount:      amount,
				TaxCategory: pancake.TaxCategory("saas"),
			},
		},
		SuccessURL: optionalString(strings.TrimSpace(returnURL)),
	})
}

// CreateWaffoPancakePrimaryProduct creates one wallet product with all
// supported pricing currencies. Checkout overrides the amount via PriceSnapshot.
func CreateWaffoPancakePrimaryProduct(ctx context.Context, merchantID, privateKey, storeID, returnURL string) (string, error) {
	storeID = strings.TrimSpace(storeID)
	if storeID == "" {
		return "", fmt.Errorf("store id is required to create a product")
	}
	// Waffo enforces per-currency minimums when saving a product.
	// https://docs.waffo.ai/zh/dashboard/products
	prices := make(pancake.Prices, len(pancakeCurrencies))
	for _, currency := range pancakeCurrencies {
		amount := "1.00"
		switch currency {
		case "HKD":
			amount = "8.00"
		case "JPY":
			amount = "100"
		}
		prices[currency] = pancake.PriceInfo{Amount: amount, TaxCategory: pancake.TaxCategory("saas")}
	}
	return createWaffoPancakeOnetimeProduct(ctx, merchantID, privateKey, pancake.CreateOnetimeProductParams{
		StoreID:    storeID,
		Name:       defaultWaffoPancakeProductName,
		Prices:     prices,
		SuccessURL: optionalString(strings.TrimSpace(returnURL)),
	})
}

// WaffoPancakePairResult is the response of CreateWaffoPancakePrimaryPair.
// When OrphanStore is true the store was created but the product wasn't,
// so the caller can surface a partial-failure message with StoreID.
type WaffoPancakePairResult struct {
	StoreID     string
	StoreName   string
	ProductID   string
	ProductName string
	OrphanStore bool
}

// CreateWaffoPancakePrimaryPair never changes an existing product or binding.
// Only a newly created store can be orphaned if the product step fails.
func CreateWaffoPancakePrimaryPair(ctx context.Context, merchantID, privateKey, returnURL string, existingStoreID *string) (*WaffoPancakePairResult, error) {
	result := &WaffoPancakePairResult{}
	if existingStoreID != nil {
		result.StoreID = strings.TrimSpace(*existingStoreID)
	} else {
		storeID, err := CreateWaffoPancakePrimaryStore(ctx, merchantID, privateKey)
		if err != nil {
			return nil, err
		}
		result.StoreID = storeID
		result.StoreName = defaultWaffoPancakeStoreName
	}

	productID, err := CreateWaffoPancakePrimaryProduct(ctx, merchantID, privateKey, result.StoreID, returnURL)
	if err != nil {
		if existingStoreID == nil {
			result.OrphanStore = true
			return result, fmt.Errorf("store created at %s but product creation failed: %w", result.StoreID, err)
		}
		return result, err
	}
	result.ProductID = productID
	result.ProductName = defaultWaffoPancakeProductName
	return result, nil
}

// SaveWaffoPancakeConfig persists the operator-controlled fields atomically
// at the end of the configuration flow via model.UpdateOptionsBulk (single
// DB transaction). A blank privateKey is treated as "keep current"
// (Stripe-style API-secret UX) and is omitted from the bulk payload.
func SaveWaffoPancakeConfig(ctx context.Context, merchantID, privateKey, returnURL, storeID, productID string, exchange *PancakeExchangeSettings, wiseToken string) error {
	merchantID = strings.TrimSpace(merchantID)
	storeID = strings.TrimSpace(storeID)
	productID = strings.TrimSpace(productID)
	if merchantID == "" || storeID == "" || productID == "" {
		return fmt.Errorf("merchant id, store id, and product id are required to save")
	}
	values := map[string]string{
		"WaffoPancakeMerchantID": merchantID,
		"WaffoPancakeReturnURL":  strings.TrimSpace(returnURL),
		"WaffoPancakeStoreID":    storeID,
		"WaffoPancakeProductID":  productID,
	}
	if pk := strings.TrimSpace(privateKey); pk != "" {
		values["WaffoPancakePrivateKey"] = pk
	}
	if exchange != nil {
		if err := exchange.Validate(); err != nil {
			return err
		}
		encoded, err := common.Marshal(exchange)
		if err != nil {
			return err
		}
		values["WaffoPancakeExchange"] = string(encoded)
	}
	if token := strings.TrimSpace(wiseToken); token != "" {
		if len(token) > 4096 || strings.ContainsAny(token, " \r\n\t") {
			return fmt.Errorf("invalid Wise credential")
		}
		values["WaffoPancakeWiseToken"] = token
	}
	if err := model.UpdateOptionsBulk(values); err != nil {
		return fmt.Errorf("persist Waffo Pancake config: %w", err)
	}
	return nil
}

type WaffoPancakeCatalogProduct struct {
	Currencies []string `json:"currencies"`
	Prices     []struct {
		Currency string `json:"currency"`
	} `json:"prices"`
	ID     string `json:"id"`
	Name   string `json:"name"`
	Status string `json:"status"`
}

// WaffoPancakeCatalogStore nests its OnetimeProducts so the UI can render a
// dependent store→product select without a second round-trip.
type WaffoPancakeCatalogStore struct {
	ID              string                       `json:"id"`
	Name            string                       `json:"name"`
	Status          string                       `json:"status"`
	ProdEnabled     bool                         `json:"prodEnabled"`
	OnetimeProducts []WaffoPancakeCatalogProduct `json:"onetimeProducts"`
}

type WaffoPancakeCatalog struct {
	Stores []WaffoPancakeCatalogStore `json:"stores"`
}

// ListWaffoPancakeCatalog queries Pancake's GraphQL `stores` for the
// merchant's stores + onetime products. A successful call also proves
// the supplied credentials authenticate (doubles as a credential probe).
func ListWaffoPancakeCatalog(ctx context.Context, merchantID, privateKey string) (*WaffoPancakeCatalog, error) {
	client, err := newWaffoPancakeClientFromCreds(merchantID, privateKey)
	if err != nil {
		return nil, err
	}

	type queryShape struct {
		Stores []WaffoPancakeCatalogStore `json:"stores"`
	}
	// `limit: 100` because the API returns a single store when limit is
	// omitted, even for multi-store merchants. Bump to paginated fetches
	// (via `offset`) if real catalogs ever cross the cap.
	resp, err := pancake.GraphQLQuery[queryShape](ctx, client, pancake.GraphQLParams{
		Query: `query {
			stores(limit: 100) {
				id
				name
				status
				prodEnabled
				onetimeProducts {
					id
					name
					status
					prices { currency }
				}
			}
		}`,
	})
	if err != nil {
		return nil, fmt.Errorf("query Waffo Pancake catalog: %w", err)
	}
	if len(resp.Errors) > 0 {
		return nil, fmt.Errorf("waffo pancake catalog query returned %d errors: %s",
			len(resp.Errors), resp.Errors[0].Message)
	}
	// Drop non-active products. Operators should only see items they can
	// actually bind without later hitting "product unavailable" at checkout.
	stores := resp.Data.Stores
	for i := range stores {
		active := stores[i].OnetimeProducts[:0]
		for _, p := range stores[i].OnetimeProducts {
			if strings.EqualFold(strings.TrimSpace(p.Status), "active") {
				if strings.EqualFold(strings.TrimSpace(stores[i].Status), "active") {
					for _, price := range p.Prices {
						if slices.Contains(pancakeCurrencies, price.Currency) && !slices.Contains(p.Currencies, price.Currency) {
							p.Currencies = append(p.Currencies, price.Currency)
						}
					}
					slices.Sort(p.Currencies)
				}
				active = append(active, p)
			}
		}
		stores[i].OnetimeProducts = active
	}
	return &WaffoPancakeCatalog{Stores: stores}, nil
}
