package snapshot

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"testing"
	"time"
)

func TestActualParserCurrencyOptIn(t *testing.T) {
	opts := ExtractOptions{URL: "https://www.amazon.com/dp/B000000001", CapturedAt: time.Unix(100, 0).UTC()}
	supported := map[string]bool{"USD": true, "EUR": true, "CAD": true}
	money := func(itemprop, value string) string {
		return "<meta itemprop=\"" + itemprop + "\" content=\"" + value + "\">"
	}
	price := func(s string) string { return "<span class=\"a-offscreen\">" + s + "</span>" }
	anchor := func(id, body string) string { return "<div id=\"" + id + "\">" + body + "</div>" }
	offer := func(body string) string {
		return "<div itemscope itemtype=\"https://schema.org/Offer\">" + body + "</div>"
	}
	current := func(txt string) string { return anchor("corePrice_feature_div", price(txt)) }
	euro := money("price", "12.34") + money("priceCurrency", "EUR")
	usd := money("price", "12.34") + money("priceCurrency", "USD")
	tests := []struct{ name, body, want string }{
		{"selected_eur", offer(current("12.34") + euro), "EUR"},
		{"selected_usd", offer(current("$12.34") + usd), "USD"},
		{"symbol_only", offer(current("$12.34") + money("price", "12.34")), ""},
		{"unsupported", offer(current("12.34") + money("price", "12.34") + money("priceCurrency", "ZZZ")), ""},
		{"metadata_amount_mismatch", offer(current("12.34") + money("price", "12.36") + money("priceCurrency", "EUR")), ""},
		{"extra_fraction_cannot_be_truncated", offer(current("12.345") + euro), ""},
		{"display_currency_conflict", offer(current("$12.34") + euro), ""},
		{"split_offer_sources", offer(current("12.34")+money("price", "12.34")) + offer(money("priceCurrency", "EUR")), ""},
		{"page_level_metadata", offer(current("12.34")) + euro, ""},
		{"shipping_nested_scope", offer(current("12.34") + offer(euro)), ""},
		{"different_offer_same_price", offer(current("12.34")) + offer(price("12.34")+euro), ""},
		{"duplicate_conflicting_code", offer(current("12.34") + euro + money("priceCurrency", "CAD")), ""},
		{"duplicate_same_code", offer(current("12.34") + euro + money("priceCurrency", "EUR")), ""},
		{"same_price_two_selected_nodes", offer(anchor("corePrice_feature_div", price("12.34")+price("12.34")) + euro), ""},
		{"duplicate_priority_anchor", offer(current("12.34")+euro) + offer(current("12.34")+euro), ""},
		{"lower_priority_offer_never_supplies_currency", offer(current("12.34")) + offer(anchor("apex_desktop", price("12.34"))+euro), ""},
		{"blank_first_node_preserves_selector_priority", offer(anchor("corePrice_feature_div", price(" ")+price("44.00"))+usd) + offer(anchor("apex_desktop", price("12.34"))+euro), "EUR"},
		{"second_supported_priority", offer(anchor("apex_desktop", price("12.34")) + euro), "EUR"},
		{"class_scoped_priority", offer("<div class=\"apexPriceToPay\">" + price("12.34") + "</div>" + euro), "EUR"},
		{"unscoped_legacy_fallback", offer(price("12.34") + euro), ""},
		{"nested_non_offer_scope", offer("<span itemscope itemtype=\"https://schema.org/PriceSpecification\">" + current("12.34") + "</span>" + euro), ""},
		{"duplicate_content_attribute_same_code", offer(current("12.34") + money("price", "12.34") + "<meta itemprop=\"priceCurrency\" content=\"EUR\" content=\"EUR\">"), ""},
		{"duplicate_content_attribute_case_fold", offer(current("12.34") + money("price", "12.34") + "<meta itemprop=\"priceCurrency\" content=\"EUR\" CONTENT=\"CAD\">"), ""},
		{"duplicate_content_attribute_unquoted", offer(current("12.34") + money("price", "12.34") + "<meta itemprop=priceCurrency content=EUR content=CAD>"), ""},
		{"duplicate_itemprop_attribute", offer(current("12.34") + money("price", "12.34") + "<meta itemprop=\"priceCurrency\" itemprop=\"priceCurrency\" content=\"EUR\">"), ""},
		{"duplicate_offer_scope_attribute", "<div itemscope itemscope itemtype=\"https://schema.org/Offer\">" + current("12.34") + euro + "</div>", ""},
		{"duplicate_offer_type_attribute", "<div itemscope itemtype=\"https://schema.org/Offer\" itemtype=\"https://schema.org/Offer\">" + current("12.34") + euro + "</div>", ""},
		{"quoted_attribute_text_is_not_attribute", offer(current("12.34") + money("price", "12.34") + "<meta itemprop=\"priceCurrency\" content=\"EUR\" data-note='content=\"CAD\"'>"), "EUR"},
		{"comment_is_not_metadata", offer(current("12.34")+euro) + "<!-- <meta content=\"EUR\" content=\"CAD\"> -->", "EUR"},
		{"raw_text_is_not_metadata", offer(current("12.34")+euro) + "<script>const x = '<meta content=\"EUR\" content=\"CAD\">';</script>", "EUR"},
		{"unrelated_attribute_duplicate", offer(current("12.34")+euro) + "<div class=\"a\" class=\"b\"></div>", "EUR"},
		{"duplicate_evidence_elsewhere_is_unknown", offer(current("12.34")+euro) + "<meta name=\"description\" content=\"one\" content=\"two\">", ""},
		{"duplicate_content_attribute", offer(current("12.34") + money("price", "12.34") + "<meta itemprop=\"priceCurrency\" content=\"EUR\" content=\"CAD\">"), ""},
		{"competing_multitoken_currency", offer(current("12.34") + euro + "<meta itemprop=\"priceCurrency alternate\" content=\"CAD\">"), ""},
		{"selected_node_is_foreign_scope", offer(anchor("corePrice_feature_div", "<span class=\"a-offscreen\" itemscope itemtype=\"https://schema.org/PriceSpecification\">12.34</span>") + euro), ""},
		{"metadata_is_another_scope", offer(current("12.34") + money("price", "12.34") + "<meta itemprop=\"priceCurrency\" content=\"EUR\" itemscope>"), ""},
		{"non_meta_duplicate_same_code", offer(current("12.34") + euro + "<span itemprop=\"priceCurrency\">EUR</span>"), ""},
		{"non_meta_conflicting_code", offer(current("12.34") + euro + "<span itemprop=\"priceCurrency\">CAD</span>"), ""},
		{"non_meta_conflicting_amount", offer(current("12.34") + euro + "<span itemprop=\"price\">99.99</span>"), ""},
		{"wrapper_meta_duplicate_amount", offer(current("12.34") + euro + "<div><span>" + money("price", "12.34") + "</span></div>"), ""},
		{"wrapper_meta_conflicting_currency", offer(current("12.34") + euro + "<div><span>" + money("priceCurrency", "CAD") + "</span></div>"), ""},
		{"wrapper_split_does_not_supply_pair", offer(current("12.34") + money("price", "12.34") + "<div>" + money("priceCurrency", "EUR") + "</div>"), ""},
		{"nested_offer_boundary_preserves_direct_pair", offer(current("12.34") + euro + offer(money("price", "99.99")+money("priceCurrency", "CAD"))), "EUR"},
		{"nested_shipping_boundary_preserves_direct_pair", offer(current("12.34") + euro + "<div itemscope itemprop=\"shippingDetails\" itemtype=\"https://schema.org/OfferShippingDetails\">" + money("price", "99.99") + money("priceCurrency", "CAD") + "</div>"), "EUR"},
		{"nested_scope_root_redeclares_price", offer(current("12.34") + euro + "<span itemscope itemprop=\"price\" itemtype=\"https://schema.org/PriceSpecification\">99.99</span>"), ""},
		{"untyped_nested_scope_not_trusted", offer(current("12.34") + euro + "<div itemscope>" + money("priceCurrency", "CAD") + "</div>"), ""},
		{"fully_qualified_conflicting_currency", offer(current("12.34") + euro + "<span itemprop=\"https://schema.org/priceCurrency\">CAD</span>"), ""},
		{"offer_itemref", "<div itemscope itemtype=\"https://schema.org/Offer\" itemref=\"outside\">" + current("12.34") + euro + "</div><span id=\"outside\" itemprop=\"priceCurrency\">CAD</span>", ""},
		{"ordinary_wrapper_itemref", offer(current("12.34") + euro + "<div itemref=\"outside\"></div>"), ""},
		{"nested_scope_itemref", offer(current("12.34") + euro + "<div itemscope itemtype=\"https://schema.org/Offer\" itemref=\"outside\"></div>"), ""},
		{"unavailable_clears_evidence", offer(current("12.34")+euro) + "<div id=\"availability\">Currently unavailable.</div>", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			doc := "<!doctype html><html><body><span id=\"productTitle\">Synthetic item</span>" + tt.body + "</body></html>"
			got, code, err := amazonWithCurrencyEvidence(doc, opts, supported)
			if err != nil || code != tt.want {
				t.Fatalf("code=%q want=%q err=%v", code, tt.want, err)
			}
			legacy, err := ExtractAmazon(doc, opts)
			if err != nil {
				t.Fatal(err)
			}
			assertSameSnapshotJSON(t, legacy, got)
		})
	}
}

// These hashes are the exact serialized legacy snapshots of the tracked
// fixtures at 50e396d8, with the fixed capture time and original URL below.
func TestPinnedLegacyProductBytesOnOriginalFixtures(t *testing.T) {
	for _, fixture := range []struct{ name, url, sha256 string }{
		{"amazon_xbox.html", "https://www.amazon.com/Microsoft-Xbox-Gaming-Console-video-game/dp/B08H75RTZ8", "0beab7bc7f5b2efb20da3a877b720ac0d84a2f9600fd9fc14ecea282ee50411d"},
		{"amazon_xbox_third_party.html", "https://www.amazon.com/dp/B0DL7CKRJ5?th=1", "6f32ee97b49f0365aadaed602f5fcdfbfc0cd7915d7fda945386b34087e95256"},
		{"amazon_xbox_unavailable.html", "https://www.amazon.com/Microsoft-Xbox-Gaming-Console-video-game/dp/B0CMVPN6GL", "ee7ce0febbc9bea4ddd7462385ac0224a686f4bb8d414b70ac682148e001f336"},
	} {
		name := fixture.name
		t.Run(name, func(t *testing.T) {
			b, err := os.ReadFile("testdata/" + name)
			if err != nil {
				t.Fatal(err)
			}
			opts := ExtractOptions{URL: fixture.url, CapturedAt: time.Unix(100, 0).UTC()}
			legacy, err := ExtractAmazon(string(b), opts)
			if err != nil {
				t.Fatal(err)
			}
			newer, _, err := amazonWithCurrencyEvidence(string(b), opts, map[string]bool{"USD": true, "EUR": true})
			if err != nil {
				t.Fatal(err)
			}
			for _, snapshot := range []Snapshot{legacy, newer} {
				if got := fmt.Sprintf("%x", sha256.Sum256(snapshotJSON(t, snapshot))); got != fixture.sha256 {
					t.Fatalf("legacy Snapshot SHA-256 = %s; want %s", got, fixture.sha256)
				}
			}
		})
	}
}

func snapshotJSON(t *testing.T, snapshot Snapshot) []byte {
	t.Helper()
	b, err := json.Marshal(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func assertSameSnapshotJSON(t *testing.T, legacy, optIn Snapshot) {
	t.Helper()
	if !bytes.Equal(snapshotJSON(t, legacy), snapshotJSON(t, optIn)) {
		t.Fatal("opt-in changed legacy Snapshot bytes")
	}
}
