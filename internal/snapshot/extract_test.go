package snapshot

import (
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestExtractAmazonObservedXboxShape(t *testing.T) {
	data, err := os.ReadFile("testdata/amazon_xbox.html")
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	got, err := ExtractAmazon(string(data), ExtractOptions{
		URL:        "https://www.amazon.com/Microsoft-Xbox-Gaming-Console-video-game/dp/B08H75RTZ8",
		CapturedAt: time.Unix(100, 0).UTC(),
	})
	if err != nil {
		t.Fatalf("extract: %v", err)
	}
	if got.Title != "Xbox Series X - Gaming Console - 1TB SSD - Includes Wireless Controller - 4K Gaming - 120FPS - Carbon Black" {
		t.Fatalf("title: %q", got.Title)
	}
	if got.Price != "637.00" || got.Currency != "USD" {
		t.Fatalf("price: %q currency=%q", got.Price, got.Currency)
	}
	if got.Seller != "Amazon Resale" || got.ShipsFrom != "Amazon" {
		t.Fatalf("seller=%q ships_from=%q", got.Seller, got.ShipsFrom)
	}
	if got.PrimeEligible == nil || *got.PrimeEligible {
		t.Fatalf("prime should be known false for free non-prime delivery: %+v", got.PrimeEligible)
	}
	if got.ShippingPrice != "0.00" || got.ShippingCurrency != "USD" {
		t.Fatalf("shipping price: %q currency=%q", got.ShippingPrice, got.ShippingCurrency)
	}
	if got.EstimatedTotal != "637.00" || got.EstimatedTotalCurrency != "USD" {
		t.Fatalf("estimated total: %q currency=%q", got.EstimatedTotal, got.EstimatedTotalCurrency)
	}
	if got.ExternalID != "B08H75RTZ8" {
		t.Fatalf("asin: %q", got.ExternalID)
	}
	if got.RequestedURL != "https://www.amazon.com/Microsoft-Xbox-Gaming-Console-video-game/dp/B08H75RTZ8" {
		t.Fatalf("requested_url: %q", got.RequestedURL)
	}
	if got.VariantKey == "" || !strings.HasPrefix(got.VariantKey, "exact-url-sha256:") {
		t.Fatalf("ambiguous fixture should use exact-url variant key: %q", got.VariantKey)
	}
	if got.ImageURL == "" || len(got.Images) < 2 {
		t.Fatalf("images: image=%q all=%+v", got.ImageURL, got.Images)
	}
	wantImages := []string{
		"https://m.media-amazon.com/images/I/61WV2vIMfFL._SX342_.jpg",
		"https://m.media-amazon.com/images/I/61WV2vIMfFL._SX425_.jpg",
	}
	if !slices.Equal(got.Images, wantImages) {
		t.Fatalf("images order: got %v, want %v", got.Images, wantImages)
	}
	if !strings.Contains(got.Description, "FASTEST, MOST POWERFUL XBOX") {
		t.Fatalf("description: %q", got.Description)
	}
	if got.Confidence != "high" || !got.RequiresUserConfirmation {
		t.Fatalf("provenance: %+v", got)
	}
}

func TestExtractAmazonVariantDimensionsCreateDeterministicKey(t *testing.T) {
	htmlA := amazonVariantFixture(`
  <div id="variation_color_name">
    <span class="a-form-label">Color:</span><span class="selection">Carbon Black</span>
  </div>
  <div id="variation_style_name">
    <span class="a-form-label">Style:</span><span class="selection">Console</span>
  </div>`)
	htmlB := amazonVariantFixture(`
  <div id="variation_style_name">
    <span class="a-form-label">Style:</span><span class="selection">Console</span>
  </div>
  <div id="variation_color_name">
    <span class="a-form-label">Color:</span><span class="selection">Carbon Black</span>
  </div>`)
	opts := ExtractOptions{
		URL:        "https://www.amazon.com/Microsoft-Xbox-Gaming-Console-video-game/dp/B08H75RTZ8?th=1",
		CapturedAt: time.Unix(100, 0).UTC(),
	}
	first, err := ExtractAmazon(htmlA, opts)
	if err != nil {
		t.Fatalf("extract first: %v", err)
	}
	second, err := ExtractAmazon(htmlB, opts)
	if err != nil {
		t.Fatalf("extract second: %v", err)
	}
	if first.RequiresUserConfirmation {
		t.Fatalf("selected dimensions should not require confirmation: %+v", first)
	}
	if first.VariantDimensions["color"] != "Carbon Black" || first.VariantDimensions["style"] != "Console" {
		t.Fatalf("variant dimensions: %+v", first.VariantDimensions)
	}
	if first.Variant != "color=Carbon Black; style=Console" {
		t.Fatalf("variant: %q", first.Variant)
	}
	if first.VariantKey == "" || !strings.HasPrefix(first.VariantKey, "asin-variant-sha256:") {
		t.Fatalf("variant key: %q", first.VariantKey)
	}
	if second.VariantKey != first.VariantKey {
		t.Fatalf("variant key must be stable across DOM order: first=%q second=%q", first.VariantKey, second.VariantKey)
	}
}

func TestExtractAmazonMissingVariantDimensionsUsesExactURLKey(t *testing.T) {
	got, err := ExtractAmazon(amazonVariantFixture(""), ExtractOptions{
		URL:        "https://www.amazon.com/Microsoft-Xbox-Gaming-Console-video-game/dp/B08H75RTZ8?th=1&psc=1",
		CapturedAt: time.Unix(100, 0).UTC(),
	})
	if err != nil {
		t.Fatalf("extract: %v", err)
	}
	if !got.RequiresUserConfirmation {
		t.Fatal("missing dimensions should require user confirmation")
	}
	if got.VariantKey == "" || !strings.HasPrefix(got.VariantKey, "exact-url-sha256:") {
		t.Fatalf("variant key: %q", got.VariantKey)
	}
	if got.Variant != "" || len(got.VariantDimensions) != 0 {
		t.Fatalf("unexpected variant fields: variant=%q dimensions=%+v", got.Variant, got.VariantDimensions)
	}
}

func amazonVariantFixture(variationHTML string) string {
	return `<!doctype html>
<html><head><link rel="canonical" href="https://www.amazon.com/dp/B08H75RTZ8"></head>
<body>
  <span id="productTitle">Xbox Series X</span>
  <div id="corePrice_feature_div"><span class="a-offscreen">$637.00</span></div>
  <img id="landingImage" src="https://m.media-amazon.com/images/I/xbox.jpg">
` + variationHTML + `
</body></html>`
}

func TestExtractAmazonUnavailableProductStillSnapshots(t *testing.T) {
	data, err := os.ReadFile("testdata/amazon_xbox_unavailable.html")
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	got, err := ExtractAmazon(string(data), ExtractOptions{
		URL:        "https://www.amazon.com/Microsoft-Xbox-Gaming-Console-video-game/dp/B0CMVPN6GL",
		CapturedAt: time.Unix(100, 0).UTC(),
	})
	if err != nil {
		t.Fatalf("extract: %v", err)
	}
	if got.Title != "Xbox Series X + Elite Core wireless controller blue" {
		t.Fatalf("title: %q", got.Title)
	}
	if got.Price != "" || got.Currency != "" {
		t.Fatalf("unavailable price should be empty: price=%q currency=%q", got.Price, got.Currency)
	}
	if got.Availability != "Currently unavailable." {
		t.Fatalf("availability: %q", got.Availability)
	}
	if got.PrimeEligible != nil {
		t.Fatalf("prime should be unknown for unavailable product: %+v", got.PrimeEligible)
	}
	if got.Confidence != "medium" {
		t.Fatalf("confidence: %q", got.Confidence)
	}
}

func TestExtractAmazonUnavailableProductSuppressesTransactionalFields(t *testing.T) {
	html := `<!doctype html>
<html><body>
  <span id="productTitle">Xbox Series X + Elite Core wireless controller blue</span>
  <div id="availability"><span class="a-size-medium">Currently unavailable.</span></div>
  <div id="corePrice_feature_div"><span class="a-offscreen">$48.48</span></div>
  <i class="a-icon a-icon-prime"></i>
  <div id="mir-layout-DELIVERY_BLOCK-slot-PRIMARY_DELIVERY_MESSAGE_LARGE">
    FREE delivery tomorrow
  </div>
  <img id="landingImage" src="https://m.media-amazon.com/images/I/xbox.jpg">
</body></html>`
	got, err := ExtractAmazon(html, ExtractOptions{
		URL:        "https://www.amazon.com/dp/B0CMVPN6GL",
		CapturedAt: time.Unix(100, 0).UTC(),
	})
	if err != nil {
		t.Fatalf("extract: %v", err)
	}
	if got.Price != "" || got.Currency != "" || got.ShippingPrice != "" || got.EstimatedTotal != "" {
		t.Fatalf("unavailable product should not expose transactional totals: price=%q currency=%q shipping=%q total=%q",
			got.Price, got.Currency, got.ShippingPrice, got.EstimatedTotal)
	}
	if got.PrimeEligible != nil {
		t.Fatalf("unavailable product should not expose Prime eligibility: %+v", got.PrimeEligible)
	}
	if got.Confidence != "medium" {
		t.Fatalf("confidence: %q", got.Confidence)
	}
}

func TestExtractAmazonThirdPartySellerAndNonPrimeShipping(t *testing.T) {
	data, err := os.ReadFile("testdata/amazon_xbox_third_party.html")
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	got, err := ExtractAmazon(string(data), ExtractOptions{
		URL:        "https://www.amazon.com/dp/B0DL7CKRJ5?th=1",
		CapturedAt: time.Unix(100, 0).UTC(),
	})
	if err != nil {
		t.Fatalf("extract: %v", err)
	}
	if got.Seller != "Sole Providers" {
		t.Fatalf("seller: %q", got.Seller)
	}
	if got.ShipsFrom != "Sole Providers" {
		t.Fatalf("ships_from: %q", got.ShipsFrom)
	}
	if got.Price != "527.99" {
		t.Fatalf("price: %q", got.Price)
	}
	if got.PrimeEligible == nil || *got.PrimeEligible {
		t.Fatalf("prime should be known false for paid/non-prime offer: %+v", got.PrimeEligible)
	}
	if !strings.Contains(got.ShippingSummary, "FREE delivery May 26 - 27") {
		t.Fatalf("shipping summary: %q", got.ShippingSummary)
	}
}

func TestExtractAmazonFallsBackToHiddenProductTitleValue(t *testing.T) {
	html := `<!doctype html>
<html><head><link rel="canonical" href="https://www.amazon.com/dp/B08H75RTZ8"></head>
<body>
  <input type="hidden" id="productTitle" name="productTitle" value="Xbox Series X - Gaming Console"/>
  <div id="corePrice_feature_div"><span class="a-offscreen">$637.00</span></div>
  <img id="landingImage" src="https://m.media-amazon.com/images/I/xbox.jpg">
</body></html>`
	got, err := ExtractAmazon(html, ExtractOptions{
		URL:        "https://www.amazon.com/dp/B08H75RTZ8",
		CapturedAt: time.Unix(100, 0).UTC(),
	})
	if err != nil {
		t.Fatalf("extract: %v", err)
	}
	if got.Title != "Xbox Series X - Gaming Console" {
		t.Fatalf("title: %q", got.Title)
	}
	if got.Confidence != "high" {
		t.Fatalf("confidence: %q", got.Confidence)
	}
}

func TestExtractAmazonFallsBackToMetadataProductTitle(t *testing.T) {
	html := `<!doctype html>
<html><head>
  <link rel="canonical" href="https://www.amazon.com/dp/B09B8V1LZ3">
  <meta property="og:title" content="Amazon Echo Dot (newest model) - Vibrant sounding speaker">
  <meta name="title" content="Ignored fallback">
</head><body>
  <div id="corePrice_feature_div"><span class="a-offscreen">$34.99</span></div>
  <img id="landingImage" src="https://m.media-amazon.com/images/I/echo.jpg">
</body></html>`
	got, err := ExtractAmazon(html, ExtractOptions{
		URL:        "https://www.amazon.com/Amazon-vibrant-helpful-routines-Charcoal/dp/B09B8V1LZ3",
		CapturedAt: time.Unix(100, 0).UTC(),
	})
	if err != nil {
		t.Fatalf("extract: %v", err)
	}
	if got.Title != "Amazon Echo Dot (newest model) - Vibrant sounding speaker" {
		t.Fatalf("title: %q", got.Title)
	}
	if got.ExternalID != "B09B8V1LZ3" {
		t.Fatalf("asin: %q", got.ExternalID)
	}
	if got.Confidence != "high" {
		t.Fatalf("confidence: %q", got.Confidence)
	}
}

func TestExtractAmazonUsesCanonicalASINWhenRequestHasNoASIN(t *testing.T) {
	html := `<!doctype html>
<html><head>
  <link rel="canonical" href="https://www.amazon.com/dp/B09B8V1LZ3">
  <meta property="og:title" content="Amazon Echo Dot (newest model) - Vibrant sounding speaker">
</head><body>
  <img id="landingImage" src="https://m.media-amazon.com/images/I/echo.jpg">
</body></html>`
	got, err := ExtractAmazon(html, ExtractOptions{
		URL:        "https://www.amazon.com/s?k=echo+dot",
		CapturedAt: time.Unix(100, 0).UTC(),
	})
	if err != nil {
		t.Fatalf("extract: %v", err)
	}
	if got.ExternalID != "B09B8V1LZ3" {
		t.Fatalf("asin: %q", got.ExternalID)
	}
}

func TestExtractAmazonRejectsDOMTitleWhenCanonicalASINDiffers(t *testing.T) {
	html := `<!doctype html>
<html><head>
  <link rel="canonical" href="https://www.amazon.com/dp/B08WRONG11">
</head><body>
  <span id="productTitle">Amazon Echo Dot</span>
  <img id="landingImage" src="https://m.media-amazon.com/images/I/echo.jpg">
</body></html>`
	got, err := ExtractAmazon(html, ExtractOptions{
		URL:        "https://www.amazon.com/Amazon-vibrant-helpful-routines-Charcoal/dp/B09B8V1LZ3",
		CapturedAt: time.Unix(100, 0).UTC(),
	})
	if err != nil {
		return
	}
	t.Fatalf("expected mismatched requested/canonical ASIN to fail closed, got external_id=%q canonical_url=%q", got.ExternalID, got.CanonicalURL)
}

func TestExtractAmazonDoesNotTrustUnsafeCanonicalURL(t *testing.T) {
	requestedURL := "https://www.amazon.com/dp/B09B8V1LZ3?th=1"
	for name, canonicalURL := range map[string]string{
		"foreign host":     "https://attacker.example/dp/B09B8V1LZ3",
		"insecure":         "http://www.amazon.com/dp/B09B8V1LZ3",
		"userinfo":         "https://user@www.amazon.com/dp/B09B8V1LZ3",
		"nonstandard port": "https://www.amazon.com:444/dp/B09B8V1LZ3",
		"missing ASIN":     "https://www.amazon.com/",
	} {
		t.Run(name, func(t *testing.T) {
			html := `<!doctype html><html><head><link rel="canonical" href="` + canonicalURL + `"></head><body>` +
				`<span id="productTitle">Amazon Echo Dot</span>` +
				`<img id="landingImage" src="https://m.media-amazon.com/images/I/echo.jpg">` +
				`</body></html>`
			got, err := ExtractAmazon(html, ExtractOptions{URL: requestedURL, CapturedAt: time.Unix(100, 0).UTC()})
			if err != nil {
				t.Fatalf("extract: %v", err)
			}
			if got.CanonicalURL != requestedURL {
				t.Fatalf("canonical_url = %q, want trusted fallback %q", got.CanonicalURL, requestedURL)
			}
		})
	}
}

func TestExtractAmazonReducesTrustedCanonicalURLToProductPath(t *testing.T) {
	const requestedURL = "https://www.amazon.com/dp/B09B8V1LZ3?th=1#details"
	html := `<!doctype html><html><head><link rel="canonical" href="https://amazon.com:443/Echo-Dot/dp/B09B8V1LZ3/ref=cm_cr?tag=page#reviews"></head><body>` +
		`<span id="productTitle">Amazon Echo Dot</span>` +
		`<img id="landingImage" src="https://m.media-amazon.com/images/I/echo.jpg">` +
		`</body></html>`
	got, err := ExtractAmazon(html, ExtractOptions{URL: requestedURL, CapturedAt: time.Unix(100, 0).UTC()})
	if err != nil {
		t.Fatalf("extract: %v", err)
	}
	if got.CanonicalURL != "https://www.amazon.com/dp/B09B8V1LZ3" {
		t.Fatalf("canonical_url = %q", got.CanonicalURL)
	}
}

func TestExtractAmazonMetadataTitleAcceptsPriceContainerEvidence(t *testing.T) {
	html := `<!doctype html>
<html><head>
  <link rel="canonical" href="https://www.amazon.com/dp/B09B8V1LZ3">
  <meta property="og:title" content="Amazon Echo Dot (newest model) - Vibrant sounding speaker">
</head><body>
  <div class="priceToPay"><span class="a-offscreen">$34.99</span></div>
</body></html>`
	got, err := ExtractAmazon(html, ExtractOptions{
		URL:        "https://www.amazon.com/Amazon-vibrant-helpful-routines-Charcoal/dp/B09B8V1LZ3",
		CapturedAt: time.Unix(100, 0).UTC(),
	})
	if err != nil {
		t.Fatalf("extract: %v", err)
	}
	if got.Title != "Amazon Echo Dot (newest model) - Vibrant sounding speaker" {
		t.Fatalf("title: %q", got.Title)
	}
	if got.Price != "34.99" || got.Confidence != "medium" {
		t.Fatalf("price/confidence: %q/%q", got.Price, got.Confidence)
	}
}

func TestExtractAmazonBroadTitleAcceptsASINPageWithPriceEvidence(t *testing.T) {
	html := `<!doctype html>
<html><head>
  <title>Amazon.com</title>
</head><body>
  <h1>Amazon Echo Dot (newest model) - Vibrant sounding speaker</h1>
  <div class="priceToPay"><span class="a-offscreen">$34.99</span></div>
</body></html>`
	got, err := ExtractAmazon(html, ExtractOptions{
		URL:        "https://www.amazon.com/Amazon-vibrant-helpful-routines-Charcoal/dp/B09B8V1LZ3",
		CapturedAt: time.Unix(100, 0).UTC(),
	})
	if err != nil {
		t.Fatalf("extract: %v", err)
	}
	if got.Title != "Amazon Echo Dot (newest model) - Vibrant sounding speaker" {
		t.Fatalf("title: %q", got.Title)
	}
	if got.Price != "34.99" || got.Confidence != "medium" {
		t.Fatalf("price/confidence: %q/%q", got.Price, got.Confidence)
	}
}

func TestExtractAmazonBroadTitlePrefersH1TitleOverContainerID(t *testing.T) {
	html := `<!doctype html>
<html><body>
  <div id="title">Store wrapper text</div>
  <h1 id="title">Amazon Echo Dot (newest model) - Vibrant sounding speaker</h1>
  <div class="priceToPay"><span class="a-offscreen">$34.99</span></div>
</body></html>`
	got, err := ExtractAmazon(html, ExtractOptions{
		URL:        "https://www.amazon.com/Amazon-vibrant-helpful-routines-Charcoal/dp/B09B8V1LZ3",
		CapturedAt: time.Unix(100, 0).UTC(),
	})
	if err != nil {
		t.Fatalf("extract: %v", err)
	}
	if got.Title != "Amazon Echo Dot (newest model) - Vibrant sounding speaker" {
		t.Fatalf("title: %q", got.Title)
	}
}

func TestExtractAmazonBroadTitleIgnoresCommentBeforeH1(t *testing.T) {
	html := `<!doctype html>
<html><body>
  <!--h1-->
  <h1>Amazon Echo Dot (newest model) - Vibrant sounding speaker</h1>
  <div class="priceToPay"><span class="a-offscreen">$34.99</span></div>
</body></html>`
	got, err := ExtractAmazon(html, ExtractOptions{
		URL:        "https://www.amazon.com/Amazon-vibrant-helpful-routines-Charcoal/dp/B09B8V1LZ3",
		CapturedAt: time.Unix(100, 0).UTC(),
	})
	if err != nil {
		t.Fatalf("extract: %v", err)
	}
	if got.Title != "Amazon Echo Dot (newest model) - Vibrant sounding speaker" {
		t.Fatalf("title: %q", got.Title)
	}
}

func TestExtractAmazonMetadataTitleAcceptsSecondPriceContainerEvidence(t *testing.T) {
	html := `<!doctype html>
<html><head>
  <link rel="canonical" href="https://www.amazon.com/dp/B09B8V1LZ3">
  <meta property="og:title" content="Amazon Echo Dot (newest model) - Vibrant sounding speaker">
</head><body>
  <div class="priceToPay"><span class="other">$0.00</span></div>
  <div class="priceToPay"><span class="a-offscreen">$34.99</span></div>
</body></html>`
	got, err := ExtractAmazon(html, ExtractOptions{
		URL:        "https://www.amazon.com/Amazon-vibrant-helpful-routines-Charcoal/dp/B09B8V1LZ3",
		CapturedAt: time.Unix(100, 0).UTC(),
	})
	if err != nil {
		t.Fatalf("extract: %v", err)
	}
	if got.Title != "Amazon Echo Dot (newest model) - Vibrant sounding speaker" {
		t.Fatalf("title: %q", got.Title)
	}
	if got.Price != "34.99" || got.Confidence != "medium" {
		t.Fatalf("price/confidence: %q/%q", got.Price, got.Confidence)
	}
}

func TestExtractAmazonRejectsMetadataTitleWithMalformedASIN(t *testing.T) {
	html := `<!doctype html>
<html><head>
  <link rel="canonical" href="https://www.amazon.com/dp/not-a-real-product">
  <meta property="og:title" content="Amazon Echo Dot (newest model) - Vibrant sounding speaker">
</head><body>
  <img id="landingImage" src="https://m.media-amazon.com/images/I/echo.jpg">
</body></html>`
	if _, err := ExtractAmazon(html, ExtractOptions{
		URL:        "https://www.amazon.com/dp/not-a-real-product",
		CapturedAt: time.Unix(100, 0).UTC(),
	}); err == nil {
		t.Fatal("expected malformed ASIN metadata to fail closed")
	}
}

func TestExtractAmazonRejectsGenericMetadataProductTitle(t *testing.T) {
	html := `<!doctype html>
<html><head>
  <link rel="canonical" href="https://www.amazon.com/dp/B09B8V1LZ3">
  <meta property="og:title" content="Amazon.com. Spend less. Smile more.">
</head><body>
  <img id="landingImage" src="https://m.media-amazon.com/images/I/echo.jpg">
</body></html>`
	if _, err := ExtractAmazon(html, ExtractOptions{
		URL:        "https://www.amazon.com/Amazon-vibrant-helpful-routines-Charcoal/dp/B09B8V1LZ3",
		CapturedAt: time.Unix(100, 0).UTC(),
	}); err == nil {
		t.Fatal("expected generic metadata title to fail closed")
	}
}

func TestExtractAmazonRejectsMetadataTitleWithoutProductEvidence(t *testing.T) {
	html := `<!doctype html>
<html><head>
  <link rel="canonical" href="https://www.amazon.com/dp/B09B8V1LZ3">
  <meta property="og:title" content="Amazon Echo Dot (newest model) - Vibrant sounding speaker">
</head><body>
  <main>Continue Shopping</main>
</body></html>`
	if _, err := ExtractAmazon(html, ExtractOptions{
		URL:        "https://www.amazon.com/Amazon-vibrant-helpful-routines-Charcoal/dp/B09B8V1LZ3",
		CapturedAt: time.Unix(100, 0).UTC(),
	}); err == nil {
		t.Fatal("expected metadata title without product evidence to fail closed")
	}
}

func TestExtractAmazonRejectsMetadataTitleWithOnlyGenericImage(t *testing.T) {
	html := `<!doctype html>
<html><head>
  <link rel="canonical" href="https://www.amazon.com/dp/B09B8V1LZ3">
  <meta property="og:title" content="Amazon Echo Dot (newest model) - Vibrant sounding speaker">
</head><body>
  <img src="https://www.amazon.com/logo.png">
</body></html>`
	if _, err := ExtractAmazon(html, ExtractOptions{
		URL:        "https://www.amazon.com/Amazon-vibrant-helpful-routines-Charcoal/dp/B09B8V1LZ3",
		CapturedAt: time.Unix(100, 0).UTC(),
	}); err == nil {
		t.Fatal("expected metadata title with only generic image to fail closed")
	}
}

func TestExtractAmazonMetadataTitleDoesNotPromoteGenericImage(t *testing.T) {
	html := `<!doctype html>
<html><head>
  <link rel="canonical" href="https://www.amazon.com/dp/B09B8V1LZ3">
  <meta property="og:title" content="Amazon Echo Dot (newest model) - Vibrant sounding speaker">
</head><body>
  <div class="priceToPay"><span class="a-offscreen">$34.99</span></div>
  <img src="https://www.amazon.com/logo.png">
</body></html>`
	got, err := ExtractAmazon(html, ExtractOptions{
		URL:        "https://www.amazon.com/Amazon-vibrant-helpful-routines-Charcoal/dp/B09B8V1LZ3",
		CapturedAt: time.Unix(100, 0).UTC(),
	})
	if err != nil {
		t.Fatalf("extract: %v", err)
	}
	if got.ImageURL != "" || len(got.Images) != 0 {
		t.Fatalf("metadata-backed capture should not promote generic image: image=%q images=%v", got.ImageURL, got.Images)
	}
	if got.Confidence != "medium" {
		t.Fatalf("confidence should remain medium without a trusted product image: %q", got.Confidence)
	}
}

func TestExtractAmazonRejectsMetadataTitleWhenCanonicalASINDiffers(t *testing.T) {
	html := `<!doctype html>
<html><head>
  <link rel="canonical" href="https://www.amazon.com/dp/B08WRONG11">
  <meta property="og:title" content="Amazon Echo Dot (newest model) - Vibrant sounding speaker">
</head><body>
  <img id="landingImage" src="https://m.media-amazon.com/images/I/echo.jpg">
</body></html>`
	if _, err := ExtractAmazon(html, ExtractOptions{
		URL:        "https://www.amazon.com/Amazon-vibrant-helpful-routines-Charcoal/dp/B09B8V1LZ3",
		CapturedAt: time.Unix(100, 0).UTC(),
	}); err == nil {
		t.Fatal("expected metadata title with mismatched canonical ASIN to fail closed")
	}
}

func TestExtractAmazonMetadataTitleAcceptsProductImageContainer(t *testing.T) {
	html := `<!doctype html>
<html><head>
  <link rel="canonical" href="https://www.amazon.com/dp/B09B8V1LZ3">
  <meta property="og:title" content="Amazon Echo Dot (newest model) - Vibrant sounding speaker">
</head><body>
  <div id="imgTagWrapperId">
    <img src="https://m.media-amazon.com/images/I/echo-inline.jpg">
  </div>
</body></html>`
	got, err := ExtractAmazon(html, ExtractOptions{
		URL:        "https://www.amazon.com/Amazon-vibrant-helpful-routines-Charcoal/dp/B09B8V1LZ3",
		CapturedAt: time.Unix(100, 0).UTC(),
	})
	if err != nil {
		t.Fatalf("extract: %v", err)
	}
	if got.Title != "Amazon Echo Dot (newest model) - Vibrant sounding speaker" {
		t.Fatalf("title: %q", got.Title)
	}
}

func TestAmazonASINFromURLRecognizesSupportedPaths(t *testing.T) {
	tests := map[string]string{
		"https://www.amazon.com/dp/B09B8V1LZ3":                                          "B09B8V1LZ3",
		"https://www.amazon.com/Amazon-vibrant-helpful-routines-Charcoal/dp/B09B8V1LZ3": "B09B8V1LZ3",
		"https://www.amazon.com/gp/product/B09B8V1LZ3":                                  "B09B8V1LZ3",
		"https://www.amazon.com/gp/aw/d/B09B8V1LZ3":                                     "B09B8V1LZ3",
		"https://www.amazon.com/gp/aw":                                                  "",
		"https://www.amazon.com/gp/anything":                                            "",
		"https://www.amazon.com/dp/not-a-real-product":                                  "",
		"https://www.amazon.com/gp/product/ref=nav":                                     "",
		"https://example.test/dp/B09B8V1LZ3":                                            "",
		"https://www.amazon.co.uk/dp/B09B8V1LZ3":                                        "",
		"https://amazon.com/dp/B09B8V1LZ3":                                              "B09B8V1LZ3",
	}
	for raw, want := range tests {
		if got := AmazonASINFromURL(raw); got != want {
			t.Fatalf("AmazonASINFromURL(%q)=%q want %q", raw, got, want)
		}
	}
}

func TestExtractAmazonFallsBackToImageWrapperPhoto(t *testing.T) {
	html := `<!doctype html>
<html><body>
  <span id="productTitle">Xbox Series X - Gaming Console</span>
  <div id="corePrice_feature_div"><span class="a-offscreen">$637.00</span></div>
  <div id="imgTagWrapperId">
    <img data-old-hires="https://m.media-amazon.com/images/I/xbox-hires.jpg"
         src="https://m.media-amazon.com/images/I/xbox-inline.jpg">
  </div>
</body></html>`
	got, err := ExtractAmazon(html, ExtractOptions{
		URL:        "https://www.amazon.com/dp/B08H75RTZ8",
		CapturedAt: time.Unix(100, 0).UTC(),
	})
	if err != nil {
		t.Fatalf("extract: %v", err)
	}
	if got.ImageURL == "" || len(got.Images) == 0 {
		t.Fatalf("expected at least one product image: image=%q images=%v", got.ImageURL, got.Images)
	}
	if got.ImageURL != "https://m.media-amazon.com/images/I/xbox-hires.jpg" {
		t.Fatalf("image_url: %q", got.ImageURL)
	}
}

func TestExtractAmazonFiltersUnsafeImageURLs(t *testing.T) {
	html := `<!doctype html>
<html><body>
  <span id="productTitle">Xbox Series X - Gaming Console</span>
  <div id="corePrice_feature_div"><span class="a-offscreen">$637.00</span></div>
  <img id="landingImage" src="http://127.0.0.1/internal.jpg"
       data-a-dynamic-image='{"http://127.0.0.1/internal.jpg":[342,342],"https://m.media-amazon.com/images/I/xbox-safe.jpg":[425,425]}'>
  <div id="imgTagWrapperId">
    <img data-old-hires="https://m.media-amazon.com/images/I/xbox-safe.jpg">
  </div>
</body></html>`
	got, err := ExtractAmazon(html, ExtractOptions{
		URL:        "https://www.amazon.com/dp/B08H75RTZ8",
		CapturedAt: time.Unix(100, 0).UTC(),
	})
	if err != nil {
		t.Fatalf("extract: %v", err)
	}
	if got.ImageURL != "https://m.media-amazon.com/images/I/xbox-safe.jpg" {
		t.Fatalf("image_url = %q, want safe fallback", got.ImageURL)
	}
	if len(got.Images) != 1 || got.Images[0] != got.ImageURL {
		t.Fatalf("images = %v, want only safe URLs", got.Images)
	}
}

func TestExtractAmazonUsesSecondaryDeliveryEstimate(t *testing.T) {
	html := `<!doctype html>
<html><body>
  <span id="productTitle">Xbox Series X - Gaming Console</span>
  <div id="corePrice_feature_div"><span class="a-offscreen">$637.00</span></div>
  <img id="landingImage" src="https://m.media-amazon.com/images/I/xbox.jpg">
  <div id="mir-layout-DELIVERY_BLOCK-slot-SECONDARY_DELIVERY_MESSAGE_LARGE">
    FREE delivery Tuesday, May 26
  </div>
</body></html>`
	got, err := ExtractAmazon(html, ExtractOptions{
		URL:        "https://www.amazon.com/dp/B08H75RTZ8",
		CapturedAt: time.Unix(100, 0).UTC(),
	})
	if err != nil {
		t.Fatalf("extract: %v", err)
	}
	if got.ShippingSummary != "FREE delivery Tuesday, May 26" {
		t.Fatalf("shipping summary: %q", got.ShippingSummary)
	}
	if got.PrimeEligible == nil || *got.PrimeEligible {
		t.Fatalf("free delivery should be known non-prime unless a prime marker is present: %+v", got.PrimeEligible)
	}
	if got.ShippingPrice != "0.00" || got.EstimatedTotal != "637.00" {
		t.Fatalf("free shipping should produce zero shipping and price-only total: shipping=%q total=%q", got.ShippingPrice, got.EstimatedTotal)
	}
}

func TestExtractAmazonAddsPaidShippingToEstimatedTotal(t *testing.T) {
	html := `<!doctype html>
<html><body>
  <span id="productTitle">Xbox Series X - Gaming Console</span>
  <div id="corePrice_feature_div"><span class="a-offscreen">$637.00</span></div>
  <img id="landingImage" src="https://m.media-amazon.com/images/I/xbox.jpg">
  <div id="mir-layout-DELIVERY_BLOCK-slot-PRIMARY_DELIVERY_MESSAGE_LARGE">
    $12.49 delivery Tuesday, May 26
  </div>
</body></html>`
	got, err := ExtractAmazon(html, ExtractOptions{
		URL:        "https://www.amazon.com/dp/B08H75RTZ8",
		CapturedAt: time.Unix(100, 0).UTC(),
	})
	if err != nil {
		t.Fatalf("extract: %v", err)
	}
	if got.ShippingPrice != "12.49" || got.ShippingCurrency != "USD" {
		t.Fatalf("shipping price: %q currency=%q", got.ShippingPrice, got.ShippingCurrency)
	}
	if got.EstimatedTotal != "649.49" || got.EstimatedTotalCurrency != "USD" {
		t.Fatalf("estimated total: %q currency=%q", got.EstimatedTotal, got.EstimatedTotalCurrency)
	}
}

func TestExtractAmazonShippingPriceIgnoresDeliveryDates(t *testing.T) {
	html := `<!doctype html>
<html><body>
  <span id="productTitle">Xbox Series X - Gaming Console</span>
  <div id="corePrice_feature_div"><span class="a-offscreen">$637.00</span></div>
  <img id="landingImage" src="https://m.media-amazon.com/images/I/xbox.jpg">
  <div id="mir-layout-DELIVERY_BLOCK-slot-PRIMARY_DELIVERY_MESSAGE_LARGE">
    Delivery May 28 for $12.49
  </div>
</body></html>`
	got, err := ExtractAmazon(html, ExtractOptions{
		URL:        "https://www.amazon.com/dp/B08H75RTZ8",
		CapturedAt: time.Unix(100, 0).UTC(),
	})
	if err != nil {
		t.Fatalf("extract: %v", err)
	}
	if got.ShippingPrice != "12.49" || got.EstimatedTotal != "649.49" {
		t.Fatalf("shipping should use dollar amount, not delivery date: shipping=%q total=%q", got.ShippingPrice, got.EstimatedTotal)
	}
}
