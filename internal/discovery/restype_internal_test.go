package discovery

import "testing"

func TestResourceTypeConsistency(t *testing.T) {
	cases := [][2]string{
		{"list_categories", "create_category"},
		{"listItems", "create_item"},
		{"createItem", "list_items"},
		{"list_addresses", "add_address"},
		{"fetch_orders", "post_order"},
	}
	for _, c := range cases {
		if a, b := resourceType(c[0]), resourceType(c[1]); a != b {
			t.Errorf("%s=%q vs %s=%q", c[0], a, c[1], b)
		}
	}
	if got := resourceType("list_categories"); got != "category" {
		t.Errorf("got %q", got)
	}
	if got := resourceType("list_addresses"); got != "address" {
		t.Errorf("got %q", got)
	}
}
