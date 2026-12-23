package snapshot

import (
	"bytes"
	"io"
	"regexp"
	"strings"

	"golang.org/x/net/html"
)

// amazonWithCurrencyEvidence is a scratch proof only; nothing calls it in the
// existing provider. An empty result means unknown. It never changes Snapshot.
func amazonWithCurrencyEvidence(doc string, opts ExtractOptions, supported map[string]bool) (Snapshot, string, error) {
	var observed string
	out, err := extractAmazon(doc, opts, func(n *html.Node, ambiguous bool, s Snapshot) {
		if !ambiguous && s.Price != "" {
			observed = observedOfferCurrency(n, s, supported)
		}
	})
	if observed != "" && ambiguousCurrencyAttributeSource(doc) {
		observed = ""
	}
	return out, observed, err
}

// Keep the existing selector order and first-node/blank semantics. Keep the
// actual selected node so offer identity cannot be guessed by matching amount.
func selectedAmazonPrice(root *html.Node) (*html.Node, bool) {
	for _, id := range []string{"corePrice_feature_div", "apex_desktop"} {
		var container *html.Node
		nContainers := 0
		walk(root, func(n *html.Node) bool {
			if attr(n, "id") == id {
				nContainers++
				if container == nil {
					container = n
				}
			}
			return true
		})
		if selected, count := priceWithin(container); selected != nil {
			return selected, count != 1 || nContainers != 1
		}
	}
	for _, class := range []string{"apexPriceToPay", "priceToPay"} {
		var selected *html.Node
		possible := make(map[*html.Node]bool)
		ambiguous := false
		walk(root, func(n *html.Node) bool {
			if hasClass(n, class) {
				price, count := priceWithin(n)
				if price != nil {
					if selected == nil {
						selected = price
					}
					possible[price] = true
					ambiguous = ambiguous || count != 1
				}
			}
			return true
		})
		if selected != nil {
			return selected, ambiguous || len(possible) != 1
		}
	}
	// Preserve legacy fallback, but an unscoped price is never provenance.
	selected, _ := priceWithin(root)
	return selected, true
}

// The first matching class wins even if blank, just as firstTextByClass does.
func priceWithin(root *html.Node) (*html.Node, int) {
	var first *html.Node
	count := 0
	walk(root, func(n *html.Node) bool {
		if hasClass(n, "a-offscreen") {
			if first == nil {
				first = n
			}
			if clean(nodeText(n)) != "" {
				count++
			}
		}
		return true
	})
	if first == nil || clean(nodeText(first)) == "" {
		return nil, 0
	}
	return first, count
}

var offerVisibleAmount = regexp.MustCompile("^(?:\\$)?(?:[0-9]+|[0-9]{1,3}(?:,[0-9]{3})+)\\.[0-9]{2}$")
var offerMetadataAmount = regexp.MustCompile("^[0-9]+\\.[0-9]{2}$")
var offerCurrencyCode = regexp.MustCompile("^[A-Z]{3}$")
var nestedSchemaType = regexp.MustCompile("^https?://schema[.]org/[A-Z][A-Za-z0-9]*$")

func observedOfferCurrency(selected *html.Node, s Snapshot, supported map[string]bool) string {
	if selected == nil || !offerVisibleAmount.MatchString(clean(nodeText(selected))) {
		return ""
	}

	// Require the selected DOM node's nearest microdata scope to be an Offer.
	// Never look at page-level, sibling, nested-scope, shipping, or JSON-LD
	// metadata to fill missing fields for an otherwise selected display price.
	var offer *html.Node
	for n := selected; n != nil; n = n.Parent {
		_, scopes := countedAttr(n, "itemscope")
		if scopes == 0 {
			continue
		}
		typ, nTypes := countedAttr(n, "itemtype")
		if n == selected || scopes != 1 || nTypes != 1 ||
			(typ != "https://schema.org/Offer" && typ != "http://schema.org/Offer") {
			return ""
		}
		offer = n
		break
	}
	if offer == nil {
		return ""
	}

	// Accept only the direct meta pair. Look through ordinary wrappers to find
	// and reject any competing declaration of these properties in this Offer.
	// A separate, well-formed Schema.org item owns its descendants, but its root
	// is still a property of the outer item and must be checked before skipping.
	_, refs := countedAttr(offer, "itemref")
	if refs != 0 {
		return ""
	}
	var amount, currency string
	var amounts, currencies int
	var scan func(*html.Node) bool
	scan = func(parent *html.Node) bool {
		for n := parent.FirstChild; n != nil; n = n.NextSibling {
			if n.Type != html.ElementNode {
				continue
			}
			name, props := countedAttr(n, "itemprop")
			_, refs := countedAttr(n, "itemref")
			_, scopes := countedAttr(n, "itemscope")
			if props > 1 || refs != 0 {
				return false
			}
			isPriceDeclaration := false
			for _, field := range strings.Fields(name) {
				switch strings.TrimPrefix(strings.TrimPrefix(field, "https://schema.org/"), "http://schema.org/") {
				case "price", "priceCurrency":
					isPriceDeclaration = true
				}
			}
			if isPriceDeclaration {
				if parent != offer || n.Data != "meta" || scopes != 0 ||
					(name != "price" && name != "priceCurrency") {
					return false
				}
				value, contents := countedAttr(n, "content")
				if contents != 1 {
					return false
				}
				switch name {
				case "price":
					amount, amounts = strings.TrimSpace(value), amounts+1
				case "priceCurrency":
					currency, currencies = strings.TrimSpace(value), currencies+1
				}
			}
			if scopes != 0 {
				typ, types := countedAttr(n, "itemtype")
				// Untyped or malformed scope boundaries cannot hide a
				// conflicting declaration. Unambiguous typed items can.
				if scopes != 1 || types != 1 || !nestedSchemaType.MatchString(typ) {
					return false
				}
				continue
			}
			if !scan(n) {
				return false
			}
		}
		return true
	}
	if !scan(offer) {
		return ""
	}
	if amounts != 1 || currencies != 1 ||
		!offerMetadataAmount.MatchString(amount) || amount != s.Price ||
		!offerCurrencyCode.MatchString(currency) || !supported[currency] ||
		(s.Currency != "" && s.Currency != currency) {
		return ""
	}
	return currency
}

func countedAttr(n *html.Node, key string) (string, int) {
	var value string
	count := 0
	for _, a := range n.Attr {
		if strings.EqualFold(a.Key, key) {
			value, count = a.Val, count+1
		}
	}
	return value, count
}

// Newer x/net tokenizers discard duplicate keys before exposing attributes.
// Refuse optional provenance when the raw source has duplicate evidence-bearing
// attributes, even outside the selected Offer. Never change the legacy Snapshot.
func ambiguousCurrencyAttributeSource(doc string) bool {
	// The DOM parser changes tokenizer raw-text mode in foreign content.
	// A standalone tokenizer can otherwise swallow real evidence markup.
	root, err := html.Parse(strings.NewReader(doc))
	if err != nil {
		return true
	}
	foreignNames := make(map[string]bool)
	walk(root, func(n *html.Node) bool {
		if n.Type == html.ElementNode && n.Namespace != "" {
			foreignNames[strings.ToLower(n.Data)] = true
		}
		return true
	})
	z := html.NewTokenizer(strings.NewReader(doc))
	var foreignText bool
	for {
		switch z.Next() {
		case html.ErrorToken:
			return z.Err() != io.EOF
		case html.StartTagToken, html.SelfClosingTagToken:
			if ambiguousCurrencyAttributeTag(z.Raw()) {
				return true
			}
			name, _ := z.TagName()
			foreignText = foreignNames[string(name)]
		case html.TextToken:
			if foreignText && currencySourceContainsTag(z.Raw()) {
				return true
			}
			foreignText = false
		default:
			foreignText = false
		}
	}
}

// A foreign and an HTML element may share a name. Without source offsets,
// swallowed tag-like text is ambiguous; ordinary text and HTML scripts whose
// names do not occur in foreign content retain their existing behavior.
func currencySourceContainsTag(raw []byte) bool {
	for {
		i := bytes.IndexByte(raw, '<')
		if i < 0 {
			return false
		}
		raw = raw[i+1:]
		if len(raw) > 0 && raw[0] == '/' {
			raw = raw[1:]
		}
		if len(raw) > 0 && (raw[0] >= 'a' && raw[0] <= 'z' || raw[0] >= 'A' && raw[0] <= 'Z') {
			return true
		}
	}
}

func ambiguousCurrencyAttributeTag(raw []byte) bool {
	const space = " \t\n\r\f"
	i := bytes.IndexAny(raw, space+"/>")
	if i < 0 {
		return true
	}
	raw = raw[i:]
	var seen uint8
	for {
		raw = bytes.TrimLeft(raw, space+"/")
		if len(raw) == 0 {
			return true
		}
		if raw[0] == '>' {
			return false
		}
		i := bytes.IndexAny(raw, space+"/=>")
		if i <= 0 {
			return true
		}
		for bit, key := range []string{"itemscope", "itemtype", "itemprop", "itemref", "content"} {
			if bytes.EqualFold(raw[:i], []byte(key)) {
				mask := uint8(1 << bit)
				if seen&mask != 0 {
					return true
				}
				seen |= mask
				break
			}
		}
		raw = bytes.TrimLeft(raw[i:], space)
		if len(raw) == 0 {
			return true
		}
		if raw[0] != '=' {
			continue
		}
		raw = bytes.TrimLeft(raw[1:], space)
		if len(raw) == 0 {
			return true
		}
		if raw[0] == '\'' || raw[0] == '"' {
			end := bytes.IndexByte(raw[1:], raw[0])
			if end < 0 {
				return true
			}
			raw = raw[end+2:]
		} else {
			end := bytes.IndexAny(raw, space+">")
			if end < 0 {
				return true
			}
			raw = raw[end:]
		}
	}
}
