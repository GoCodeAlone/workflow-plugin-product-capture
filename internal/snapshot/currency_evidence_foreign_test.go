package snapshot

import (
	"strings"
	"testing"
	"time"

	"golang.org/x/net/html"
)

// Exercises the real parser. A standalone Tokenizer treats SVG title as
// RCDATA, while html.Parse treats its children at an HTML integration point.
func TestActualParserForeignCurrencyDuplicate(t *testing.T) {
	price := "<div id=\"corePrice_feature_div\"><span class=\"a-offscreen\">12.34</span></div>"
	offer := func(currency string) string {
		return "<div itemscope itemtype=\"https://schema.org/Offer\">" + price +
			"<meta itemprop=\"price\" content=\"12.34\">" + currency + "</div>"
	}
	valid := "<meta itemprop=\"priceCurrency\" content=\"EUR\">"
	duplicate := "<meta itemprop=\"priceCurrency\" content=\"EUR\" content=\"CAD\">"
	logo := "<svg><title>Ordinary logo</title><path d=\"M0 0\"></path></svg>"
	script := "<script>const example = '<meta itemprop=\"priceCurrency\" content=\"EUR\" content=\"CAD\">';</script>"
	cases := []struct {
		name          string
		body          string
		foreignParent bool
		duplicate     bool
		want          string
	}{
		{"svg_title_duplicate", "<svg><title>" + offer(duplicate) + "</title></svg>", true, true, ""},
		{"mathml_svg_title_duplicate", "<math><mtext><svg><title>" + offer(duplicate) + "</title></svg></mtext></math>", true, true, ""},
		// An omitted foreign title end tag must not hide later HTML evidence
		// from the raw guard after the DOM parser has closed the math element.
		{"mathml_title_before_html_duplicate", "<math><title>Math label</math>" + offer(duplicate), false, true, ""},
		{"ordinary_html", offer(valid), false, false, "EUR"},
		{"ordinary_svg_logo", logo + offer(valid), false, false, "EUR"},
		{"ordinary_svg_logo_and_html_script", logo + script + offer(valid), false, false, "EUR"},
	}
	opts := ExtractOptions{
		URL:        "https://www.amazon.com/dp/B000000001",
		CapturedAt: time.Unix(100, 0).UTC(),
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			doc := "<!doctype html><html><body><span id=\"productTitle\">Synthetic item</span>" + tc.body + "</body></html>"
			root, err := html.Parse(strings.NewReader(doc))
			if err != nil {
				t.Fatal(err)
			}
			selected, ambiguous := selectedAmazonPrice(root)
			if selected == nil || ambiguous || selected.Namespace != "" {
				t.Fatal("fixture did not select one HTML price node")
			}
			var foreignParent bool
			for n := selected.Parent; n != nil; n = n.Parent {
				foreignParent = foreignParent || n.Namespace != ""
			}
			if foreignParent != tc.foreignParent {
				t.Fatalf("foreign ancestor=%v want=%v", foreignParent, tc.foreignParent)
			}
			currencies := 0
			walk(root, func(n *html.Node) bool {
				if n.Type == html.ElementNode && n.Data == "meta" && attr(n, "itemprop") == "priceCurrency" {
					currencies++
					if n.Namespace != "" {
						t.Fatal("fixture currency meta is not an HTML element")
					}
					if tc.duplicate {
						value, count := countedAttr(n, "content")
						if value != "EUR" || count != 1 {
							t.Fatalf("fixture requires the pinned parser's deduplication; content=%q count=%d", value, count)
						}
					}
				}
				return true
			})
			if currencies != 1 {
				t.Fatalf("actual parsed currency nodes=%d want=1", currencies)
			}
			got, currency, err := amazonWithCurrencyEvidence(doc, opts, map[string]bool{"EUR": true, "CAD": true})
			if err != nil {
				t.Fatal(err)
			}
			legacy, err := ExtractAmazon(doc, opts)
			if err != nil {
				t.Fatal(err)
			}
			assertSameSnapshotJSON(t, legacy, got)
			if currency != tc.want {
				t.Fatalf("currency=%q want=%q", currency, tc.want)
			}
		})
	}
}
