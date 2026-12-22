package service

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/model"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	pancake "github.com/waffo-com/waffo-pancake-sdk-go"
)

type rateTransport func(*http.Request) (*http.Response, error)

func (rt rateTransport) RoundTrip(r *http.Request) (*http.Response, error) { return rt(r) }

func TestPancakeSignedPayment(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	require.NoError(t, err)
	opts := &pancake.VerifyWebhookOptions{PublicKey: string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))}
	now := time.Now().UTC()
	body := fmt.Sprintf(`{"id":"PAY_fixture","eventType":"order.completed","mode":"test","storeId":"STO_fixture","timestamp":%q,"data":{"orderMerchantExternalId":"trade","orderId":"ORD_fixture","merchantProvidedBuyerIdentity":"new-api-user-42","paymentId":"PAY_fixture","paymentStatus":"succeeded","orderStatus":"completed","currency":"USD","chargedAmount":"10.00","listPrice":{"subtotal":"9.09","taxAmount":"0.91","total":"10.00"},"paymentTimestamp":%q,"localCurrency":"CNY","localAmount":"74.16"}}`, now.Format(time.RFC3339), now.Format(time.RFC3339))
	digest := sha256.Sum256([]byte(fmt.Sprintf("%d.%s", now.UnixMilli(), body)))
	signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	require.NoError(t, err)
	header := fmt.Sprintf("t=%d,v1=%s", now.UnixMilli(), base64.StdEncoding.EncodeToString(signature))
	event, err := verifyPancakeWebhook(body, header, opts)
	require.NoError(t, err)
	assert.Equal(t, "test", event.Mode)
	assert.Equal(t, "PAY_fixture", event.Data.PaymentID)
	assert.Equal(t, now.Format(time.RFC3339), event.Data.PaymentTimestamp)
	assert.True(t, event.Data.matchesQuote(&model.PancakeQuote{Currency: "USD", Price: "9.09"}))
	_, err = verifyPancakeWebhook(strings.Replace(body, "trade", "changed", 1), header, opts)
	require.Error(t, err)
	_, err = VerifyConfiguredWaffoPancakeWebhook(body, header)
	require.Error(t, err)
}

func TestPancakeTaxAndCurrency(t *testing.T) {
	q := &model.PancakeQuote{Currency: "CNY", Price: "10.00", TaxIncluded: true}
	d := WaffoPancakeWebhookData{Currency: "CNY", Subtotal: "9.09", TaxAmount: "0.91", Total: "10.00", ChargedAmount: "10"}
	assert.True(t, d.matchesQuote(q))
	d.Subtotal, d.Total, d.ChargedAmount = "10", "10.91", "10.91"
	assert.False(t, d.matchesQuote(q))
	q.TaxIncluded = false
	assert.True(t, d.matchesQuote(q))
	d.ChargedAmount = "9.50"
	assert.False(t, d.matchesQuote(q))
	d.Currency, d.ChargedAmount = "USD", "10.91"
	assert.False(t, d.matchesQuote(q))
}

func TestPancakeRateFallback(t *testing.T) {
	old, options := http.DefaultTransport, common.OptionMap
	pancakeRates.Clear()
	t.Cleanup(func() { http.DefaultTransport = old; common.OptionMap = options; pancakeRates.Clear() })
	common.OptionMap = map[string]string{"WaffoPancakeWiseToken": "test-token"}
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	var wise, frank int
	failWise, failAll := false, false
	http.DefaultTransport = rateTransport(func(r *http.Request) (*http.Response, error) {
		assert.Equal(t, "GET", r.Method)
		assert.Nil(t, r.Body)
		assert.Empty(t, r.Header.Get("Cookie"))
		body := `{"base":"CNY","quote":"USD","date":"2026-12-01","rate":0.125}`
		status := 200
		switch r.URL.Host {
		case "api.wise.com":
			wise++
			assert.Equal(t, "/2026Q4/rates?source=USD&target=CNY", r.URL.RequestURI())
			assert.Equal(t, "Bearer test-token", r.Header.Get("Authorization"))
			body = `[{"source":"USD","target":"CNY","time":"2026-12-01T00:00:00Z","rate":7.2}]`
			if failWise {
				status = 429
			}
		case "api.frankfurter.dev":
			frank++
			assert.Equal(t, "/v2/rate/USD/CNY", r.URL.RequestURI())
			assert.Empty(t, r.Header.Get("Authorization"))
			if failAll {
				return nil, context.DeadlineExceeded
			}
		default:
			t.Fatalf("unexpected host %s", r.URL.Host)
		}
		return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body))}, nil
	})
	s := PancakeExchangeSettings{Source: "wise"}
	r, err := s.Rate(t.Context(), "USD", now)
	require.NoError(t, err)
	assert.Equal(t, "7.2", r.CNY.String())
	failWise = true
	_, err = s.Rate(t.Context(), "USD", now.Add(14*time.Minute))
	require.NoError(t, err)
	assert.Equal(t, 1, wise)
	fallbackAt := now.Add(15 * time.Minute)
	r, err = s.Rate(t.Context(), "USD", fallbackAt)
	require.NoError(t, err)
	assert.Equal(t, "frankfurter", r.Source)
	assert.Equal(t, "8", r.CNY.String())
	failAll = true
	_, err = s.Rate(t.Context(), "USD", fallbackAt.Add(6*time.Hour-time.Second))
	require.NoError(t, err)
	assert.Equal(t, 1, frank)
	r, err = s.Rate(t.Context(), "USD", fallbackAt.Add(6*time.Hour))
	require.NoError(t, err)
	assert.Equal(t, 2, frank)
	assert.True(t, r.Cached)
	r, err = s.Rate(t.Context(), "USD", fallbackAt.Add(24*time.Hour-time.Minute))
	require.NoError(t, err)
	assert.Equal(t, fallbackAt.Unix(), r.FetchedAt)
	_, err = s.Rate(t.Context(), "USD", fallbackAt.Add(24*time.Hour))
	require.Error(t, err)
	s.Overrides = map[string]string{"USD": "7.4"}
	r, err = s.Rate(t.Context(), "USD", now.Add(30*time.Hour))
	require.NoError(t, err)
	assert.Equal(t, "manual", r.Source)
	r, err = s.Rate(t.Context(), "CNY", now.Add(30*time.Hour))
	require.NoError(t, err)
	assert.Equal(t, "1", r.CNY.String())
	s.Overrides = nil
	http.DefaultTransport = rateTransport(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`[{"source":"USD","target":"CNY","time":"2026-12-02T06:00:00Z","rate":7.3}]`))}, nil
	})
	r, err = s.Rate(t.Context(), "USD", now.Add(30*time.Hour))
	require.NoError(t, err)
	assert.Equal(t, "7.3", r.CNY.String())
}

func TestPancakeRateRejectsInvalidPairs(t *testing.T) {
	old := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = old })
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	for _, body := range []string{
		`{"base":"GBP","quote":"USD","date":"2026-12-01","rate":1}`,
		`{"base":"USD","quote":"CNY","date":"2026-12-01","rate":0}`,
		`{"base":"USD","quote":"CNY","date":"2026-11-01","rate":7.2}`,
		`{"base":"USD","quote":"CNY","date":"2026-12-01","rate":"NaN"}`,
	} {
		http.DefaultTransport = rateTransport(func(r *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
		})
		_, err := fetchPancakeRate(t.Context(), "frankfurter", "USD", "", now)
		require.Error(t, err)
	}
	_, err := fetchPancakeRate(t.Context(), "wise", "USD", "", now)
	require.Error(t, err)
}
