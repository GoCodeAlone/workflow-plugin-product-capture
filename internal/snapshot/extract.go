package snapshot

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/html"
)

type ExtractOptions struct {
	URL          string
	RequestedURL string
	CapturedAt   time.Time
}

func ExtractAmazon(htmlText string, opts ExtractOptions) (Snapshot, error) {
	return extractAmazon(htmlText, opts, nil)
}

func extractAmazon(htmlText string, opts ExtractOptions, onOffer func(*html.Node, bool, Snapshot)) (Snapshot, error) {
	root, err := html.Parse(strings.NewReader(htmlText))
	if err != nil {
		return Snapshot{}, fmt.Errorf("parse html: %w", err)
	}
	now := opts.CapturedAt
	if now.IsZero() {
		now = time.Now().UTC()
	}
	requestedURL := strings.TrimSpace(opts.RequestedURL)
	if requestedURL == "" {
		requestedURL = opts.URL
	}
	requestedASIN := asinFromURL(requestedURL)
	canonicalURL, err := trustedAmazonCanonicalURL(
		firstAttr(root, "link", "rel", "canonical", "href"),
		opts.URL,
		requestedASIN,
	)
	if err != nil {
		return Snapshot{}, err
	}
	canonicalASIN := asinFromURL(canonicalURL)
	out := Snapshot{
		Provider:                 "browser_capture",
		ProviderVersion:          "amazon-dom-v1",
		Merchant:                 "amazon",
		URL:                      opts.URL,
		RequestedURL:             requestedURL,
		ExternalID:               firstNonEmpty(requestedASIN, canonicalASIN),
		CapturedAt:               now,
		RequiresUserConfirmation: true,
		CanonicalURL:             canonicalURL,
	}
	domTitle := firstNonEmpty(
		firstTextByID(root, "productTitle"),
		firstAttrByID(root, "productTitle", "value"),
	)
	metadataTitle := amazonMetadataTitle(root, opts.URL, out.CanonicalURL)
	broadTitle := amazonBroadProductTitle(root, opts.URL, out.CanonicalURL)
	out.Title = firstNonEmpty(domTitle, metadataTitle, broadTitle)
	trustedImageURL := firstAllowedAmazonImageURL(
		firstAttrByID(root, "landingImage", "src"),
		firstProductContainerImageAttr(root, "data-old-hires"),
		firstProductContainerImageAttr(root, "src"),
	)
	out.ImageURL = trustedImageURL
	if domTitle != "" && out.ImageURL == "" {
		out.ImageURL = firstAllowedAmazonImageURL(
			firstProductImageAttr(root, "data-old-hires"),
			firstProductImageAttr(root, "src"),
		)
	}
	out.Images = allowedAmazonImageURLs(dynamicImages(firstAttrByID(root, "landingImage", "data-a-dynamic-image")))
	if out.ImageURL != "" && !contains(out.Images, out.ImageURL) {
		out.Images = append([]string{out.ImageURL}, out.Images...)
	}
	rawPrice := firstNonEmpty(
		firstTextBySelector(root, "corePrice_feature_div", "a-offscreen"),
		firstTextBySelector(root, "apex_desktop", "a-offscreen"),
		firstTextByClassUnderClass(root, "apexPriceToPay", "a-offscreen"),
		firstTextByClassUnderClass(root, "priceToPay", "a-offscreen"),
		firstTextByClass(root, "a-offscreen"),
	)
	out.Price, out.Currency = normalizePrice(rawPrice)
	out.Availability = amazonAvailability(root)
	out.Seller = amazonSeller(root)
	out.ShipsFrom = amazonShipsFrom(root, out.Seller)
	out.ShippingSummary = amazonShippingSummary(root)
	out.ShippingPrice, out.ShippingCurrency = amazonShippingPrice(out.ShippingSummary)
	out.EstimatedTotal, out.EstimatedTotalCurrency = estimatedTotal(out.Price, out.Currency, out.ShippingPrice, out.ShippingCurrency)
	out.PrimeEligible = amazonPrimeEligible(root, out.ShippingSummary)
	out.Rating = firstNonEmpty(firstTextByID(root, "acrPopover"), firstTextByClass(root, "a-icon-alt"))
	out.ReviewCount = firstTextByID(root, "acrCustomerReviewText")
	out.Description = strings.Join(textsByClassUnderID(root, "feature-bullets", "a-list-item", 8), "\n")
	out.VariantDimensions = amazonVariantDimensions(root)
	if len(out.VariantDimensions) > 0 {
		out.Variant = formatVariantDimensions(out.VariantDimensions)
		out.VariantKey = asinVariantKey(out.ExternalID, out.CanonicalURL, out.RequestedURL, out.VariantDimensions)
		out.RequiresUserConfirmation = false
	} else {
		out.VariantKey = exactURLVariantKey(out.RequestedURL)
		out.RequiresUserConfirmation = true
	}
	if amazonUnavailable(out.Availability) {
		clearTransactionalFields(&out)
	}
	if out.Title == "" {
		return Snapshot{}, errors.New("amazon product title not found")
	}
	if out.Price != "" && out.ImageURL != "" {
		out.Confidence = "high"
	} else {
		out.Confidence = "medium"
	}
	if onOffer != nil {
		n, ambiguous := selectedAmazonPrice(root)
		if n == nil || clean(nodeText(n)) != rawPrice {
			ambiguous = true
		}
		onOffer(n, ambiguous, out)
	}
	return out, nil
}

func trustedAmazonCanonicalURL(candidate, fallback, requestedASIN string) (string, error) {
	fallback = strings.TrimSpace(fallback)
	if !isTrustedAmazonURL(fallback) {
		return "", errors.New("amazon capture URL is not a trusted HTTPS Amazon URL")
	}
	candidate = strings.TrimSpace(candidate)
	if candidate == "" || !isTrustedAmazonURL(candidate) {
		return fallback, nil
	}
	candidateASIN := asinFromURL(candidate)
	if requestedASIN != "" {
		if candidateASIN == "" {
			return fallback, nil
		}
		if candidateASIN != requestedASIN {
			return "", fmt.Errorf("amazon canonical ASIN %q does not match requested ASIN %q", candidateASIN, requestedASIN)
		}
	} else if candidateASIN == "" {
		return fallback, nil
	}
	return "https://www.amazon.com/dp/" + candidateASIN, nil
}

func isTrustedAmazonURL(raw string) bool {
	parsed, err := url.ParseRequestURI(strings.TrimSpace(raw))
	if err != nil || parsed.Scheme != "https" || parsed.User != nil || (parsed.Port() != "" && parsed.Port() != "443") {
		return false
	}
	host := strings.ToLower(strings.TrimSuffix(parsed.Hostname(), "."))
	return host == "amazon.com" || host == "www.amazon.com"
}

func IsAllowedAmazonImageURL(raw string) bool {
	parsed, err := url.ParseRequestURI(strings.TrimSpace(raw))
	if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" || parsed.User != nil || (parsed.Port() != "" && parsed.Port() != "443") {
		return false
	}
	host := strings.ToLower(strings.TrimSuffix(parsed.Hostname(), "."))
	return host == "m.media-amazon.com" ||
		host == "images.amazon.com" ||
		(strings.HasPrefix(host, "images-") && strings.HasSuffix(host, ".amazon.com")) ||
		strings.HasSuffix(host, ".ssl-images-amazon.com") ||
		strings.HasSuffix(host, ".images-amazon.com")
}

func firstAllowedAmazonImageURL(values ...string) string {
	for _, value := range values {
		value = strings.TrimSpace(value)
		if IsAllowedAmazonImageURL(value) {
			return value
		}
	}
	return ""
}

func allowedAmazonImageURLs(values []string) []string {
	filtered := make([]string, 0, len(values))
	for _, value := range values {
		if IsAllowedAmazonImageURL(value) {
			filtered = append(filtered, value)
		}
	}
	return uniqueNonEmpty(filtered)
}

func amazonVariantDimensions(root *html.Node) map[string]string {
	dims := map[string]string{}
	walk(root, func(n *html.Node) bool {
		id := attr(n, "id")
		if !strings.HasPrefix(id, "variation_") {
			return true
		}
		value := firstTextByClass(n, "selection")
		if value == "" {
			return true
		}
		key := amazonVariantDimensionKey(id, firstTextByClass(n, "a-form-label"))
		if key == "" {
			return true
		}
		dims[key] = value
		return true
	})
	if len(dims) == 0 {
		return nil
	}
	return dims
}

func amazonVariantDimensionKey(id, label string) string {
	label = strings.TrimSuffix(clean(label), ":")
	if label != "" {
		return normalizedVariantKey(label)
	}
	key := strings.TrimPrefix(id, "variation_")
	key = strings.TrimSuffix(key, "_name")
	return normalizedVariantKey(strings.ReplaceAll(key, "_", " "))
}

func normalizedVariantKey(value string) string {
	value = strings.ToLower(clean(value))
	value = strings.ReplaceAll(value, " ", "_")
	value = strings.Trim(value, "_")
	return value
}

func formatVariantDimensions(dimensions map[string]string) string {
	keys := sortedDimensionKeys(dimensions)
	parts := make([]string, 0, len(keys))
	for _, key := range keys {
		parts = append(parts, key+"="+dimensions[key])
	}
	return strings.Join(parts, "; ")
}

func asinVariantKey(externalID, canonicalURL, requestedURL string, dimensions map[string]string) string {
	material := strings.Builder{}
	material.WriteString("amazon-variant\n")
	material.WriteString(firstNonEmpty(externalID, canonicalURL, requestedURL))
	for _, key := range sortedDimensionKeys(dimensions) {
		material.WriteByte('\n')
		material.WriteString(key)
		material.WriteByte('=')
		material.WriteString(dimensions[key])
	}
	sum := sha256.Sum256([]byte(material.String()))
	return "asin-variant-sha256:" + hex.EncodeToString(sum[:])
}

func exactURLVariantKey(requestedURL string) string {
	sum := sha256.Sum256([]byte(requestedURL))
	return "exact-url-sha256:" + hex.EncodeToString(sum[:])
}

func sortedDimensionKeys(dimensions map[string]string) []string {
	keys := make([]string, 0, len(dimensions))
	for key := range dimensions {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func amazonUnavailable(availability string) bool {
	availability = strings.ToLower(clean(availability))
	return strings.Contains(availability, "currently unavailable") ||
		strings.Contains(availability, "temporarily out of stock") ||
		strings.Contains(availability, "out of stock")
}

func amazonMetadataTitle(root *html.Node, requestedURL, canonicalURL string) string {
	if !amazonMetadataProductEvidence(root, requestedURL, canonicalURL) {
		return ""
	}
	return firstNonEmpty(
		cleanAmazonMetadataTitle(firstAttr(root, "meta", "property", "og:title", "content")),
		cleanAmazonMetadataTitle(firstAttr(root, "meta", "name", "title", "content")),
	)
}

func amazonBroadProductTitle(root *html.Node, requestedURL, canonicalURL string) string {
	if !amazonMetadataProductEvidence(root, requestedURL, canonicalURL) {
		return ""
	}
	for _, title := range []string{
		firstTextByAttr(root, "data-testid", "product-title"),
		firstTextByTagAndID(root, "h1", "title"),
		firstTextByTag(root, "h1"),
	} {
		if cleaned := cleanAmazonMetadataTitle(title); cleaned != "" {
			return cleaned
		}
	}
	return ""
}

func amazonMetadataProductEvidence(root *html.Node, requestedURL, canonicalURL string) bool {
	requestedASIN := asinFromURL(requestedURL)
	canonicalASIN := asinFromURL(canonicalURL)
	if requestedASIN != "" && canonicalASIN != "" && requestedASIN != canonicalASIN {
		return false
	}
	if requestedASIN == "" && canonicalASIN == "" {
		return false
	}
	return firstNonEmpty(
		firstAttrByID(root, "landingImage", "src"),
		firstAttrByID(root, "landingImage", "data-a-dynamic-image"),
		firstProductContainerImageAttr(root, "data-old-hires"),
		firstProductContainerImageAttr(root, "src"),
		firstTextBySelector(root, "corePrice_feature_div", "a-offscreen"),
		firstTextBySelector(root, "apex_desktop", "a-offscreen"),
		firstTextByClassUnderClass(root, "apexPriceToPay", "a-offscreen"),
		firstTextByClassUnderClass(root, "priceToPay", "a-offscreen"),
		amazonAvailability(root),
	) != ""
}

func cleanAmazonMetadataTitle(raw string) string {
	title := clean(raw)
	if title == "" {
		return ""
	}
	lower := strings.ToLower(title)
	for _, blocked := range []string{
		"amazon.com. spend less. smile more.",
		"robot check",
		"captcha",
		"sign in",
		"unusual activity",
		"security challenge",
	} {
		if strings.Contains(lower, blocked) {
			return ""
		}
	}
	return title
}

func clearTransactionalFields(out *Snapshot) {
	out.Price = ""
	out.Currency = ""
	out.Seller = ""
	out.ShipsFrom = ""
	out.ShippingSummary = ""
	out.ShippingPrice = ""
	out.ShippingCurrency = ""
	out.EstimatedTotal = ""
	out.EstimatedTotalCurrency = ""
	out.PrimeEligible = nil
}

func amazonAvailability(root *html.Node) string {
	return cleanAvailability(firstNonEmpty(
		firstTextByClassUnderID(root, "availability", "primary-availability-message"),
		firstTextByID(root, "outOfStock"),
		firstTextByID(root, "availability"),
	))
}

func amazonSeller(root *html.Node) string {
	seller := firstTextByID(root, "sellerProfileTriggerId")
	if seller != "" {
		return seller
	}
	merchant := firstTextByID(root, "merchant-info")
	if merchant != "" {
		re := regexp.MustCompile(`(?i)\bSold by\s+(.+?)(?:\s+and\s+Fulfilled by|\s+and\s+fulfilled by|\.|$)`)
		if match := re.FindStringSubmatch(merchant); len(match) == 2 {
			return clean(match[1])
		}
	}
	return offerDisplayValue(root, "Seller")
}

func amazonShipsFrom(root *html.Node, seller string) string {
	merchant := firstTextByID(root, "merchant-info")
	if strings.Contains(strings.ToLower(merchant), "fulfilled by amazon") {
		return "Amazon"
	}
	if value := offerDisplayValue(root, "Ships from"); value != "" {
		return value
	}
	if value := offerDisplayValue(root, "Shipper / Seller"); value != "" {
		return value
	}
	if seller != "" && strings.Contains(firstTextByID(root, "offerDisplayFeatures_desktop"), "Shipper / Seller") {
		return seller
	}
	if seller == "Amazon.com" || seller == "Amazon Resale" {
		return "Amazon"
	}
	return ""
}

func amazonShippingSummary(root *html.Node) string {
	return firstNonEmpty(
		firstTextByID(root, "mir-layout-DELIVERY_BLOCK-slot-PRIMARY_DELIVERY_MESSAGE_LARGE"),
		firstTextByID(root, "mir-layout-DELIVERY_BLOCK-slot-SECONDARY_DELIVERY_MESSAGE_LARGE"),
		firstTextByID(root, "deliveryBlockMessage"),
		firstTextByID(root, "primeShippingMessage_feature_div"),
	)
}

func amazonPrimeEligible(root *html.Node, shippingSummary string) *bool {
	if classExists(root, "a-icon-prime") {
		return boolPtr(true)
	}
	shipping := strings.ToLower(shippingSummary)
	if strings.Contains(shipping, "prime") {
		return boolPtr(true)
	}
	if strings.Contains(shipping, "free delivery") || strings.Contains(shipping, "free shipping") {
		return boolPtr(false)
	}
	return nil
}

func amazonShippingPrice(shippingSummary string) (string, string) {
	summary := strings.ToLower(clean(shippingSummary))
	if summary == "" {
		return "", ""
	}
	if strings.Contains(summary, "free delivery") || strings.Contains(summary, "free shipping") {
		return "0.00", "USD"
	}
	return normalizeUSDPrice(shippingSummary)
}

func estimatedTotal(price, currency, shippingPrice, shippingCurrency string) (string, string) {
	if price == "" || currency == "" || shippingPrice == "" || shippingCurrency == "" || currency != shippingCurrency {
		return "", ""
	}
	priceCents, ok := parseMoneyCents(price)
	if !ok {
		return "", ""
	}
	shippingCents, ok := parseMoneyCents(shippingPrice)
	if !ok {
		return "", ""
	}
	return formatMoneyCents(priceCents + shippingCents), currency
}

func offerDisplayValue(root *html.Node, label string) string {
	container := nodeByID(root, "offerDisplayFeatures_desktop")
	if container == nil {
		return ""
	}
	fields := strings.Fields(clean(nodeText(container)))
	if len(fields) == 0 {
		return ""
	}
	labelFields := strings.Fields(strings.ToLower(label))
	for i := 0; i+len(labelFields) < len(fields); i++ {
		if !fieldsEqualFold(fields[i:i+len(labelFields)], labelFields) {
			continue
		}
		start := i + len(labelFields)
		if start >= len(fields) {
			return ""
		}
		out := []string{}
		for j := start; j < len(fields); j++ {
			word := strings.Trim(fields[j], " /")
			if isOfferDisplayStopWord(word) {
				break
			}
			out = append(out, fields[j])
			if len(out) >= 6 {
				break
			}
		}
		value := clean(strings.Join(out, " "))
		parts := strings.Fields(value)
		if len(parts)%2 == 0 && len(parts) > 0 {
			half := len(parts) / 2
			if sameWordSlice(parts[:half], parts[half:]) {
				value = strings.Join(parts[:half], " ")
			}
		}
		return value
	}
	return ""
}

func fieldsEqualFold(values, lowerLabel []string) bool {
	if len(values) != len(lowerLabel) {
		return false
	}
	for i := range values {
		if strings.ToLower(strings.Trim(values[i], " /")) != lowerLabel[i] {
			return false
		}
	}
	return true
}

func sameWordSlice(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !strings.EqualFold(a[i], b[i]) {
			return false
		}
	}
	return true
}

func isOfferDisplayStopWord(word string) bool {
	switch strings.ToLower(word) {
	case "", "shipper", "seller", "condition", "returns", "return", "payment", "gift", "support", "packaging":
		return true
	default:
		return false
	}
}

func firstTextByID(root *html.Node, id string) string {
	var found string
	walk(root, func(n *html.Node) bool {
		if attr(n, "id") == id {
			found = nodeText(n)
			return false
		}
		return true
	})
	return clean(found)
}

func firstTextByClass(root *html.Node, className string) string {
	var found string
	walk(root, func(n *html.Node) bool {
		if hasClass(n, className) {
			found = nodeText(n)
			return false
		}
		return true
	})
	return clean(found)
}

func firstTextByAttr(root *html.Node, attrName, attrValue string) string {
	var found string
	walk(root, func(n *html.Node) bool {
		if attr(n, attrName) == attrValue {
			found = nodeText(n)
			return false
		}
		return true
	})
	return clean(found)
}

func firstTextByTag(root *html.Node, tag string) string {
	var found string
	walk(root, func(n *html.Node) bool {
		if n.Type == html.ElementNode && strings.EqualFold(n.Data, tag) {
			found = nodeText(n)
			return false
		}
		return true
	})
	return clean(found)
}

func firstTextByTagAndID(root *html.Node, tag, id string) string {
	var found string
	walk(root, func(n *html.Node) bool {
		if n.Type == html.ElementNode && strings.EqualFold(n.Data, tag) && attr(n, "id") == id {
			found = nodeText(n)
			return false
		}
		return true
	})
	return clean(found)
}

func firstTextByClassUnderID(root *html.Node, id, className string) string {
	container := nodeByID(root, id)
	if container == nil {
		return ""
	}
	return firstTextByClass(container, className)
}

func firstTextByClassUnderClass(root *html.Node, containerClass, className string) string {
	var found string
	walk(root, func(n *html.Node) bool {
		if !hasClass(n, containerClass) {
			return true
		}
		if text := firstTextByClass(n, className); text != "" {
			found = text
			return false
		}
		return true
	})
	return found
}

func firstTextBySelector(root *html.Node, id, className string) string {
	container := nodeByID(root, id)
	if container == nil {
		return ""
	}
	return firstTextByClass(container, className)
}

func textsByClassUnderID(root *html.Node, id, className string, limit int) []string {
	container := nodeByID(root, id)
	if container == nil {
		return nil
	}
	out := []string{}
	walk(container, func(n *html.Node) bool {
		if len(out) >= limit {
			return false
		}
		if hasClass(n, className) {
			if text := clean(nodeText(n)); text != "" {
				out = append(out, text)
			}
		}
		return true
	})
	return out
}

func firstAttrByID(root *html.Node, id, name string) string {
	var found string
	walk(root, func(n *html.Node) bool {
		if attr(n, "id") == id {
			found = attr(n, name)
			return false
		}
		return true
	})
	return strings.TrimSpace(found)
}

func firstAttr(root *html.Node, tag, attrName, attrValue, want string) string {
	var found string
	walk(root, func(n *html.Node) bool {
		if n.Type == html.ElementNode && n.Data == tag && strings.EqualFold(attr(n, attrName), attrValue) {
			found = attr(n, want)
			return false
		}
		return true
	})
	return strings.TrimSpace(found)
}

func firstProductImageAttr(root *html.Node, name string) string {
	for _, id := range []string{"imgTagWrapperId", "main-image-container"} {
		container := nodeByID(root, id)
		if container == nil {
			continue
		}
		if value := firstImageAttr(container, name); value != "" {
			return value
		}
	}
	return firstImageAttr(root, name)
}

func firstProductContainerImageAttr(root *html.Node, name string) string {
	for _, id := range []string{"imgTagWrapperId", "main-image-container"} {
		container := nodeByID(root, id)
		if container == nil {
			continue
		}
		if value := firstImageAttr(container, name); value != "" {
			return value
		}
	}
	return ""
}

func firstImageAttr(root *html.Node, name string) string {
	var found string
	walk(root, func(n *html.Node) bool {
		if n.Type == html.ElementNode && n.Data == "img" {
			found = attr(n, name)
			return found == ""
		}
		return true
	})
	return strings.TrimSpace(found)
}

func nodeByID(root *html.Node, id string) *html.Node {
	var found *html.Node
	walk(root, func(n *html.Node) bool {
		if attr(n, "id") == id {
			found = n
			return false
		}
		return true
	})
	return found
}

func walk(n *html.Node, fn func(*html.Node) bool) bool {
	if n == nil {
		return true
	}
	if !fn(n) {
		return false
	}
	for child := n.FirstChild; child != nil; child = child.NextSibling {
		if !walk(child, fn) {
			return false
		}
	}
	return true
}

func attr(n *html.Node, name string) string {
	for _, a := range n.Attr {
		if strings.EqualFold(a.Key, name) {
			return a.Val
		}
	}
	return ""
}

func hasClass(n *html.Node, className string) bool {
	for _, part := range strings.Fields(attr(n, "class")) {
		if part == className {
			return true
		}
	}
	return false
}

func classExists(root *html.Node, className string) bool {
	found := false
	walk(root, func(n *html.Node) bool {
		if hasClass(n, className) {
			found = true
			return false
		}
		return true
	})
	return found
}

func nodeText(n *html.Node) string {
	var b strings.Builder
	walk(n, func(child *html.Node) bool {
		if child.Type == html.TextNode {
			b.WriteString(child.Data)
			b.WriteByte(' ')
		}
		return true
	})
	return b.String()
}

func clean(value string) string {
	return strings.Join(strings.Fields(value), " ")
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

func dynamicImages(raw string) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	var parsed map[string][]int
	if err := json.Unmarshal([]byte(raw), &parsed); err != nil {
		return nil
	}
	out := make([]string, 0, len(parsed))
	for img := range parsed {
		out = append(out, img)
	}
	sort.Strings(out)
	return out
}

func uniqueNonEmpty(values []string) []string {
	out := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" || contains(out, value) {
			continue
		}
		out = append(out, value)
	}
	return out
}

func normalizePrice(raw string) (string, string) {
	raw = clean(raw)
	if raw == "" {
		return "", ""
	}
	currency := ""
	if strings.HasPrefix(raw, "$") {
		currency = "USD"
	}
	re := regexp.MustCompile(`[0-9][0-9,]*(\.[0-9]{2})?`)
	price := re.FindString(raw)
	price = strings.ReplaceAll(price, ",", "")
	return price, currency
}

func normalizeUSDPrice(raw string) (string, string) {
	re := regexp.MustCompile(`\$\s*([0-9][0-9,]*(?:\.[0-9]{2})?)`)
	match := re.FindStringSubmatch(raw)
	if len(match) != 2 {
		return "", ""
	}
	return strings.ReplaceAll(match[1], ",", ""), "USD"
}

func parseMoneyCents(value string) (int64, bool) {
	parts := strings.Split(value, ".")
	if len(parts) > 2 || parts[0] == "" {
		return 0, false
	}
	dollars, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil {
		return 0, false
	}
	cents := int64(0)
	if len(parts) == 2 {
		fraction := parts[1]
		if len(fraction) == 1 {
			fraction += "0"
		}
		if len(fraction) != 2 {
			return 0, false
		}
		cents, err = strconv.ParseInt(fraction, 10, 64)
		if err != nil {
			return 0, false
		}
	}
	return dollars*100 + cents, true
}

func formatMoneyCents(cents int64) string {
	return fmt.Sprintf("%d.%02d", cents/100, cents%100)
}

func cleanAvailability(raw string) string {
	raw = clean(raw)
	if idx := strings.Index(raw, " Delivering to "); idx >= 0 {
		raw = strings.TrimSpace(raw[:idx])
	}
	if idx := strings.Index(raw, "{"); idx >= 0 {
		raw = strings.TrimSpace(raw[:idx])
	}
	return raw
}

func boolPtr(value bool) *bool {
	return &value
}

func asinFromURL(raw string) string {
	parsed, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	parts := strings.Split(parsed.Path, "/")
	for i, part := range parts {
		if part == "dp" && i+1 < len(parts) {
			return normalizeASIN(parts[i+1])
		}
		if part == "gp" && i+2 < len(parts) && parts[i+1] == "product" {
			return normalizeASIN(parts[i+2])
		}
		if part == "gp" && i+3 < len(parts) && parts[i+1] == "aw" && parts[i+2] == "d" {
			return normalizeASIN(parts[i+3])
		}
	}
	return ""
}

// AmazonASINFromURL returns the normalized ASIN from a supported Amazon product path.
func AmazonASINFromURL(raw string) string {
	parsed, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	host := strings.TrimSuffix(strings.ToLower(parsed.Hostname()), ".")
	if host != "amazon.com" && host != "www.amazon.com" {
		return ""
	}
	return asinFromURL(raw)
}

func normalizeASIN(value string) string {
	value = strings.ToUpper(strings.TrimSpace(value))
	if matched, _ := regexp.MatchString(`^[A-Z0-9]{10}$`, value); !matched {
		return ""
	}
	return value
}

func contains(values []string, value string) bool {
	for _, v := range values {
		if v == value {
			return true
		}
	}
	return false
}
