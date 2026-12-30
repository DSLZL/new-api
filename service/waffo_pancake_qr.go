package service

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"image"
	_ "image/jpeg"
	_ "image/png"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/QuantumNous/new-api/common"
	"github.com/makiuchi-d/gozxing"
	"github.com/makiuchi-d/gozxing/qrcode"
	"golang.org/x/net/html"
)

// These routes and the indexed response format belong to Pancake's hosted
// checkout. A change to either must fail closed on the existing wallet order.
const pancakeReadOrder = "/_app/remote/zrprli/getCashierOrderRemote"
const pancakeSubmitPayment = "/_app/remote/1ehem3a/submitPaymentRemote"

var (
	errPancakeCode    = errors.New("Pancake payment code unavailable")
	errPancakeUnknown = errors.New("Pancake cashier outcome unknown")
	pancakeKey        = regexp.MustCompile(`^[A-Za-z0-9_-]{16,256}$`)
	cashierMid        = regexp.MustCompile(`[,{]mid:"([A-Za-z0-9_-]{1,80})"`)
	cashierLanguage   = regexp.MustCompile(`[,{]lang:"([a-zA-Z_-]{2,20})"`)
	cashierMethod     = regexp.MustCompile(`[,{]id:"([A-Za-z0-9_-]{1,80})",name:"([A-Za-z ]{1,20})"`)
	cashierChannel    = regexp.MustCompile(`[,{]channelIds:\["([A-Za-z0-9_-]{1,80})"\]`)
)

type PancakeQR struct {
	Value     string
	ExpiresAt time.Time
}

func PancakePaymentCode(ctx context.Context, checkout, environment, method string) (*PancakeQR, error) {
	host := "cashier.waffo.com"
	if environment == "test" {
		host = "cashier-sandbox.waffo.com"
	} else if environment != "prod" {
		return nil, errPancakeCode
	}
	u, err := url.Parse(checkout)
	if err != nil || u.Scheme != "https" || u.Host != host || u.User != nil || u.Fragment != "" || u.RawPath != "" {
		return nil, errPancakeCode
	}
	key := strings.TrimPrefix(u.Path, "/")
	if !pancakeKey.MatchString(key) || (method != "wechat" && method != "alipay") {
		return nil, errPancakeCode
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, checkout, nil)
	if err != nil {
		return nil, errPancakeCode
	}
	req.Header.Set("Accept", "text/html")
	page, err := readPancakeResponse(req)
	if err != nil {
		return nil, err
	}
	// Read only the order data embedded in the page. Never execute its scripts.
	z := html.NewTokenizer(bytes.NewReader(page))
	for token := z.Next(); token != html.ErrorToken; token = z.Next() {
		if token != html.StartTagToken || z.Token().Data != "script" || z.Next() != html.TextToken {
			continue
		}
		script := string(z.Text())
		if !strings.Contains(script, `key:"`+key+`"`) || !strings.Contains(script, "paymentInfo:") {
			continue
		}
		match := cashierMid.FindStringSubmatch(script)
		// The page may omit testMode. Bind by the exact environment host,
		// order key and merchant, then verify mockRequest on the QR response.
		if match == nil {
			return nil, errPancakeCode
		}
		return fetchPancakeQR(ctx, u, key, match[1], method, script, environment == "test")
	}
	return nil, errPancakeCode
}

func readPancakeResponse(req *http.Request) ([]byte, error) {
	client := http.Client{
		Transport:     http.DefaultClient.Transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	res, err := client.Do(req)
	// A dropped keep-alive connection is safe to retry for reads only.
	if req.Method == http.MethodGet && (errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)) && req.Context().Err() == nil {
		res, err = client.Do(req.Clone(req.Context()))
	}
	if err != nil {
		return nil, errPancakeUnknown
	}
	defer res.Body.Close()
	if res.StatusCode >= 500 || res.StatusCode == http.StatusRequestTimeout {
		return nil, errPancakeUnknown
	}
	if res.StatusCode != http.StatusOK {
		return nil, errPancakeCode
	}
	const limit = 1 << 20
	data, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil {
		return nil, errPancakeUnknown
	}
	if len(data) > limit {
		return nil, errPancakeCode
	}
	return data, nil
}

// Submit only a single preselected wallet with no required inputs or challenge.
// All field values come from this order, never from a previous checkout.
func pancakeWalletForm(script, key, method string) ([]byte, error) {
	_, group, ok := strings.Cut(script, "payMethodGroups:[")
	if !ok || !strings.Contains(script, "paymentOrderId:null") || !strings.Contains(script, "paymentInfo:{}") {
		return nil, errPancakeCode
	}
	_, list, ok := strings.Cut(group, "list:[{")
	if !ok {
		return nil, errPancakeCode
	}
	option, _, ok := strings.Cut(list, "availableForNow:true")
	if !ok || len(option) > 1500 || strings.Contains(option, "availableForNow:false") || !strings.HasPrefix(option, `countryCode:"CHN"`) ||
		!strings.Contains(option, "requiredParams:{}") || !strings.Contains(option, "requiredParamsDetail:{}") ||
		!strings.Contains(option, "needChannelDecision:false") || !strings.Contains(option, "channelPreParams:null") {
		return nil, errPancakeCode
	}
	lang := cashierLanguage.FindStringSubmatch(script)
	wallet := cashierMethod.FindStringSubmatch(option)
	channel := cashierChannel.FindStringSubmatch(option)
	if lang == nil || wallet == nil || channel == nil || !matchesPancakeWallet(method, wallet[2]) {
		return nil, errPancakeCode
	}
	fields := map[string]int{"orderKey": 1, "payMethodId": 2, "requiredParamValueMap": 3, "channelIds": 4, "country": 6, "frozenDisplayLang": 7}
	payload, err := common.Marshal([]any{fields, key, wallet[1], struct{}{}, []int{5}, channel[1], "CHN", lang[1]})
	if err != nil {
		return nil, errPancakeCode
	}
	return common.Marshal(map[string]any{"payload": base64.RawURLEncoding.EncodeToString(payload), "refreshes": []string{}})
}

func matchesPancakeWallet(method, name string) bool {
	return method == "wechat" && strings.EqualFold(name, "WECHATPAY") || method == "alipay" && strings.EqualFold(name, "ALIPAY")
}

func fetchPancakeQR(ctx context.Context, u *url.URL, key, mid, method, script string, test bool) (*PancakeQR, error) {
	read := strings.Contains(script, `codeType:"QR_CODE"`)
	var body []byte
	var err error
	if !read {
		body, err = pancakeWalletForm(script, key, method)
		if err != nil {
			return nil, err
		}
	}
	raw, err := pancakeCashierRequest(ctx, u, key, mid, body)
	if !read && errors.Is(err, errPancakeUnknown) && ctx.Err() == nil {
		// A lost POST response may already have started the payment. Only
		// read the same cashier order. Never resubmit or create a new order.
		raw, err = pancakeCashierRequest(ctx, u, key, mid, nil)
	}
	if err != nil {
		return nil, err
	}
	qr, err := decodePancakeQR(raw, key, mid, method, test)
	if err != nil {
		return nil, err
	}
	if method == "alipay" {
		qr.Value, err = pancakeAlipayImage(ctx, qr.Value)
		if err != nil {
			return nil, err
		}
	}
	if qr.Value == u.String() || !qr.ExpiresAt.After(time.Now()) {
		return nil, errPancakeCode
	}
	return qr, nil
}

func pancakeCashierRequest(ctx context.Context, u *url.URL, key, mid string, body []byte) ([]byte, error) {
	origin := "https://" + u.Host
	var req *http.Request
	var err error
	if body == nil {
		payload, encodeErr := common.Marshal([]any{[]any{"__skrao", 1}, map[string]int{"orderKey": 2}, key})
		if encodeErr != nil {
			return nil, errPancakeCode
		}
		endpoint := origin + pancakeReadOrder + "?payload=" + base64.RawURLEncoding.EncodeToString(payload)
		req, err = http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	} else {
		req, err = http.NewRequestWithContext(ctx, http.MethodPost, origin+pancakeSubmitPayment, bytes.NewReader(body))
	}
	if err != nil {
		return nil, errPancakeCode
	}
	if req.Method == http.MethodPost {
		req.Header.Set("Origin", origin)
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Referer", u.String())
	req.Header.Set("X-Mid", mid)
	req.Header.Set("X-Order-Key", key)
	req.Header.Set("X-Sveltekit-Pathname", u.Path)
	search := ""
	if u.RawQuery != "" {
		search = "?" + u.RawQuery
	}
	req.Header.Set("X-Sveltekit-Search", search)
	return readPancakeResponse(req)
}

// The cashier serializes each value once. Object properties are indices into
// this array, not values. Follow only the response's order, never a sibling.
type cashierValues []any

func (v cashierValues) field(obj any, name string) any {
	fields, _ := obj.(map[string]any)
	index, ok := fields[name].(float64)
	if !ok || index < 0 || index >= float64(len(v)) || index != float64(int(index)) {
		return nil
	}
	return v[int(index)]
}

func decodePancakeQR(raw []byte, key, mid, method string, test bool) (*PancakeQR, error) {
	var envelope struct{ Type, Data string }
	var v cashierValues
	if common.Unmarshal(raw, &envelope) != nil || envelope.Type != "result" || common.UnmarshalJsonStr(envelope.Data, &v) != nil || len(v) == 0 {
		return nil, errPancakeCode
	}
	order := v.field(v.field(v[0], "_"), "data")
	if nested := v.field(order, "order"); nested != nil {
		order = nested
	}
	name, _ := v.field(order, "payMethodName").(string)
	if v.field(order, "key") != key || v.field(order, "mid") != mid || !matchesPancakeWallet(method, name) {
		return nil, errPancakeCode
	}
	info := v.field(order, "paymentInfo")
	mock, _ := v.field(info, "mockRequest").(bool)
	code, _ := v.field(info, "code").(string)
	millis, _ := v.field(info, "channelExpireTime").(float64)
	expires := time.UnixMilli(int64(millis))
	if v.field(info, "codeType") != "QR_CODE" || mock != test || code == "" || len(code) > 2048 || !expires.After(time.Now()) {
		return nil, errPancakeCode
	}
	return &PancakeQR{Value: code, ExpiresAt: expires}, nil
}

// Alipay+ returns a reference to an image, sometimes wrapped in HTML. Only
// extract the inline image. Never send the cashier page or its scripts to the buyer.
func pancakeAlipayImage(ctx context.Context, ref string) (string, error) {
	u, err := url.Parse(ref)
	if err != nil || u.Scheme != "https" || u.Host != "qr.alipayplus.com" || u.User != nil || u.Path != "/showQrImage" || u.RawPath != "" || u.Fragment != "" || u.Query().Get("code") == "" {
		return "", errPancakeCode
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ref, nil)
	if err != nil {
		return "", errPancakeCode
	}
	req.Header.Set("Accept", "*/*")
	data, err := readPancakeResponse(req)
	if err != nil {
		return "", err
	}
	if !bytes.HasPrefix(data, []byte("\x89PNG")) && !bytes.HasPrefix(data, []byte{0xff, 0xd8}) {
		z := html.NewTokenizer(bytes.NewReader(data))
		var encoded string
		for token := z.Next(); token != html.ErrorToken; token = z.Next() {
			if token != html.StartTagToken && token != html.SelfClosingTagToken {
				continue
			}
			element := z.Token()
			if element.Data != "img" {
				continue
			}
			for _, attr := range element.Attr {
				if attr.Key != "src" {
					continue
				}
				mime, payload, _ := strings.Cut(attr.Val, ",")
				if mime == "data:image/png;base64" || mime == "data:image/jpeg;base64" {
					if encoded != "" {
						return "", errPancakeCode
					}
					encoded = payload
				}
			}
		}
		if encoded == "" {
			return "", errPancakeCode
		}
		data, err = base64.StdEncoding.DecodeString(encoded)
		if err != nil {
			return "", errPancakeCode
		}
	}
	config, format, err := image.DecodeConfig(bytes.NewReader(data))
	if err != nil || (format != "png" && format != "jpeg") || config.Width > 1024 || config.Height > 1024 {
		return "", errPancakeCode
	}
	img, _, err := image.Decode(bytes.NewReader(data))
	if err != nil {
		return "", errPancakeCode
	}
	bitmap, err := gozxing.NewBinaryBitmapFromImage(img)
	if err != nil {
		return "", errPancakeCode
	}
	result, err := qrcode.NewQRCodeReader().DecodeWithoutHints(bitmap)
	if err != nil || result.GetText() == "" || len(result.GetText()) > 2048 {
		return "", errPancakeCode
	}
	return result.GetText(), nil
}
