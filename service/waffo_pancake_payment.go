package service

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/model"
	"github.com/QuantumNous/new-api/setting"
	"github.com/shopspring/decimal"
	pancake "github.com/waffo-com/waffo-pancake-sdk-go"
	"gorm.io/gorm"
)

// Use the authenticated payment query only for fields absent from a signed notification.
func (d *WaffoPancakeWebhookData) completeAmounts(ctx context.Context) error {
	client, err := newWaffoPancakeClient()
	if err != nil {
		return err
	}
	type response struct {
		Payment struct {
			ID, OrderID, Status, OrderMerchantExternalID, RefundStatus string
			SnapshotAmountDetails                                      struct{ Subtotal, TaxAmount, Total, Currency string }
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	res, err := pancake.GraphQLQuery[response](ctx, client, pancake.GraphQLParams{
		Query:     `query($paymentId:String!){payment(id:$paymentId){id orderId status refundStatus orderMerchantExternalId snapshotAmountDetails{subtotal taxAmount total currency}}}`,
		Variables: map[string]any{"paymentId": d.PaymentID},
	})
	if err != nil {
		return err
	}
	if len(res.Errors) > 0 {
		return errors.New("Pancake payment lookup unavailable")
	}
	p := res.Data.Payment
	a := p.SnapshotAmountDetails
	if p.ID != d.PaymentID || p.OrderID != d.OrderID || p.OrderMerchantExternalID != d.OrderMerchantExternalID ||
		p.Status != "succeeded" || p.RefundStatus != "" && p.RefundStatus != "none" || a.Currency != d.Currency {
		return ErrPancakeUnverified
	}
	for _, pair := range [][2]string{{d.Total, a.Total}, {d.Subtotal, a.Subtotal}, {d.TaxAmount, a.TaxAmount}} {
		if pair[0] == "" {
			continue
		}
		if !pancakeDecimal.MatchString(pair[0]) || !pancakeDecimal.MatchString(pair[1]) {
			return ErrPancakeUnverified
		}
		signed, _ := decimal.NewFromString(pair[0])
		retrieved, _ := decimal.NewFromString(pair[1])
		if !signed.Equal(retrieved) {
			return ErrPancakeUnverified
		}
	}
	d.Total, d.Subtotal, d.TaxAmount = a.Total, a.Subtotal, a.TaxAmount
	return nil
}

func (d WaffoPancakeWebhookData) matchesQuote(q *model.PancakeQuote) bool {
	if d.Currency != q.Currency {
		return false
	}
	charged := d.ChargedAmount
	if charged == "" {
		charged = d.Amount
	}
	fields := []string{charged, d.Total, d.Subtotal, d.TaxAmount, q.Price}
	var amounts [5]decimal.Decimal
	for i, raw := range fields {
		if !pancakeDecimal.MatchString(raw) {
			return false
		}
		n, err := decimal.NewFromString(raw)
		if err != nil {
			return false
		}
		amounts[i] = n
	}
	total, subtotal := amounts[1], amounts[2]
	if !amounts[0].Equal(total) || !subtotal.Add(amounts[3]).Equal(total) || !total.IsPositive() {
		return false
	}
	if q.TaxIncluded {
		return total.Equal(amounts[4])
	}
	return subtotal.Equal(amounts[4])
}

// VerifyPancakePayment accepts only an already signature-verified order.completed event.
// Persist proof separately so a wallet capacity failure can be retried by an administrator.
func VerifyPancakePayment(ctx context.Context, event *WaffoPancakeWebhookEvent) (string, error) {
	if event == nil || event.EventType != "order.completed" {
		return "", ErrPancakeUnverified
	}
	d := event.Data
	trade := strings.TrimSpace(d.OrderMerchantExternalID)
	if trade == "" {
		return "", ErrPancakeUnverified
	}
	db := model.DB.WithContext(ctx)
	var order model.TopUp
	if err := db.Where("trade_no = ?", trade).First(&order).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return "", ErrPancakeUnverified
		}
		return "", err
	}
	if order.PaymentProvider != model.PaymentProviderWaffoPancake || order.PaymentMethod != model.PaymentMethodWaffoPancake ||
		strings.TrimSpace(d.MerchantProvidedBuyerIdentity) != WaffoPancakeBuyerIdentityFromUserID(order.UserId) {
		return "", ErrPancakeUnverified
	}
	if order.Status == common.TopUpStatusSuccess {
		return "", nil
	}
	if order.Status != common.TopUpStatusPending {
		return "", ErrPancakeUnverified
	}
	q := order.Pancake
	if q == nil {
		if event.Mode != "prod" || event.StoreID == "" || event.StoreID != strings.TrimSpace(setting.WaffoPancakeStoreID) {
			return "", ErrPancakeUnverified
		}
		return trade, nil
	}
	if event.Mode != q.Environment || event.StoreID == "" || event.StoreID != q.StoreID {
		return "", ErrPancakeUnverified
	}
	if order.PancakePayment != nil {
		if *order.PancakePayment != d.PaymentID {
			return "", ErrPancakeUnverified
		}
		return trade, nil
	}
	paid, parseErr := time.Parse(time.RFC3339, d.PaymentTimestamp)
	reason := ""
	switch {
	case d.OrderStatus != "completed" || d.PaymentStatus != "succeeded" || d.OrderID == "" || d.PaymentID == "" || len(d.PaymentID) > 128:
		reason = "payment"
	case parseErr != nil || paid.Unix() < order.CreateTime || paid.Unix() >= order.ExpiresAt || paid.After(time.Now().Add(time.Minute)):
		reason = "payment_time"
	case d.Currency != q.Currency:
		reason = "currency"
	default:
		if d.Subtotal == "" || d.Total == "" || d.TaxAmount == "" {
			if err := d.completeAmounts(ctx); err != nil {
				if !errors.Is(err, ErrPancakeUnverified) {
					return "", err
				}
				reason = "payment"
			}
		}
		if !d.matchesQuote(q) {
			reason = "amount"
		}
	}
	updates := map[string]any{"pancake_review": reason}
	switch {
	case reason != "":
	case event.Mode == "test":
		updates["status"] = "test"
	case event.Mode == "prod":
		updates["pancake_payment"] = d.PaymentID
		updates["pancake_paid_at"] = paid.Unix()
	default:
		return "", ErrPancakeUnverified
	}
	write := db.Model(&model.TopUp{}).Where("id = ? AND status = ? AND pancake_payment IS NULL", order.Id, common.TopUpStatusPending)
	result := write.Updates(updates)
	if result.Error != nil {
		var count int64
		if err := db.Model(&model.TopUp{}).Where("pancake_payment = ? AND id <> ?", d.PaymentID, order.Id).Count(&count).Error; err == nil && count != 0 {
			err = db.Model(&model.TopUp{}).Where("id = ? AND status = ? AND pancake_payment IS NULL", order.Id, common.TopUpStatusPending).Update("pancake_review", "duplicate").Error
			if err == nil {
				return "", ErrPancakeUnverified
			}
		}
		return "", result.Error
	}
	if reason != "" {
		return "", ErrPancakeUnverified
	}
	if event.Mode == "test" || result.RowsAffected == 0 {
		return "", nil
	}
	return trade, nil
}
