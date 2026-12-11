package fixture

import (
	"strings"
	"testing"
)

func all() []Fixture {
	return []Fixture{
		OrdersTwoTenant(), OrdersNoProtected(), OrdersPaged(),
		NBFCTwoBorrower(), UPITwoCustomer(), HealthcareTwoPatient(),
		ManufacturingTwoPlant(), CommerceTelecomTwoTenant(),
	}
}

// The lab and the runner pick a fixture by name, so two fixtures must never share one.
func TestFixtureNamesAreUnique(t *testing.T) {
	seen := map[string]bool{}
	for _, f := range all() {
		if f.Name == "" {
			t.Fatal("a fixture has no name")
		}
		if seen[f.Name] {
			t.Errorf("fixture name %q is used twice", f.Name)
		}
		seen[f.Name] = true
	}
}

// Every protected value is fabricated and tagged BAS-SIM, so a disclosure found in a response is attributable to the
// fixture and never mistaken for (or hiding) real customer data.
func TestEveryProtectedValueIsTaggedSynthetic(t *testing.T) {
	for _, f := range all() {
		for _, o := range f.Objects {
			for k, v := range o.Protected {
				if !strings.HasPrefix(v, "BAS-SIM") {
					t.Errorf("%s: %s.%s = %q is not tagged BAS-SIM", f.Name, o.ID, k, v)
				}
			}
		}
	}
}

// Both sides of the lab must agree on who owns what: every owner, assignee and parent must exist in the same fixture,
// and identities and objects must be unambiguous.
func TestOwnershipReferencesResolve(t *testing.T) {
	for _, f := range all() {
		customers := map[string]bool{}
		names := map[string]bool{}
		for _, id := range f.Identities {
			if names[id.Name] {
				t.Errorf("%s: identity %q appears twice", f.Name, id.Name)
			}
			names[id.Name] = true
			if customers[id.CustomerID] {
				t.Errorf("%s: customer id %q appears twice", f.Name, id.CustomerID)
			}
			customers[id.CustomerID] = true
			// A fixture names a secret; it never holds one.
			if !strings.HasPrefix(id.TokenRef, "apibas/lab/") {
				t.Errorf("%s: identity %q token ref %q is not a lab secret reference", f.Name, id.Name, id.TokenRef)
			}
		}
		objects := map[string]bool{}
		items := map[string]bool{}
		for _, o := range f.Objects {
			if objects[o.ID] {
				t.Errorf("%s: object id %q appears twice", f.Name, o.ID)
			}
			objects[o.ID] = true
			for _, it := range o.Items {
				if items[it.ID] {
					t.Errorf("%s: item id %q belongs to more than one parent", f.Name, it.ID)
				}
				items[it.ID] = true
			}
		}
		for _, o := range f.Objects {
			if !customers[o.OwnerID] {
				t.Errorf("%s: %s is owned by %q, which is not an identity in the fixture", f.Name, o.ID, o.OwnerID)
			}
			if o.Assignee != "" && !customers[o.Assignee] {
				t.Errorf("%s: %s is assigned to %q, which is not an identity in the fixture", f.Name, o.ID, o.Assignee)
			}
			if o.Parent != "" && !objects[o.Parent] {
				t.Errorf("%s: %s names parent %q, which is not an object in the fixture", f.Name, o.ID, o.Parent)
			}
		}
	}
}

func TestLookupsFindAndMiss(t *testing.T) {
	f := OrdersTwoTenant()
	if id, ok := f.Identity("customer-a"); !ok || id.CustomerID != "cust-a" || id.RevokedTokenRef == "" {
		t.Errorf("Identity(customer-a) = %+v, %v; want cust-a with a revoked token ref", id, ok)
	}
	if _, ok := f.Identity("nobody"); ok {
		t.Error("Identity(nobody) reported found")
	}
	if o, ok := f.Object("ORD-2001"); !ok || o.OwnerID != "cust-b" {
		t.Errorf("Object(ORD-2001) = %+v, %v; want owner cust-b", o, ok)
	}
	if _, ok := f.Object("ORD-0000"); ok {
		t.Error("Object(ORD-0000) reported found")
	}
}

// OrdersNoProtected proves a 2xx with nothing sensitive is inconclusive; it must carry no protected value, and building
// it must not strip the protected values from the fixture it is derived from.
func TestOrdersNoProtectedHasNothingSensitiveAndLeavesTheBaseIntact(t *testing.T) {
	for _, o := range OrdersNoProtected().Objects {
		if len(o.Protected) != 0 {
			t.Errorf("%s still has protected values: %v", o.ID, o.Protected)
		}
	}
	for _, o := range OrdersTwoTenant().Objects {
		if len(o.Protected) == 0 {
			t.Errorf("OrdersTwoTenant %s lost its protected values", o.ID)
		}
	}
}

// The paged fixture must hold more orders than the largest page the fixed build allows (100), all owned by one
// customer, each with its own protected values so a leak is attributable to one order.
func TestOrdersPagedExceedsTheLargestPage(t *testing.T) {
	if PagedOrderCount <= 100 {
		t.Fatalf("PagedOrderCount = %d; it must exceed the largest page (100)", PagedOrderCount)
	}
	f := OrdersPaged()
	base := len(OrdersTwoTenant().Objects)
	if got := len(f.Objects) - base; got != PagedOrderCount {
		t.Fatalf("paged orders = %d, want %d", got, PagedOrderCount)
	}
	seen := map[string]string{}
	for _, o := range f.Objects[base:] {
		if o.OwnerID != "cust-b" {
			t.Errorf("%s owned by %q, want cust-b", o.ID, o.OwnerID)
		}
		for _, v := range o.Protected {
			if prev, dup := seen[v]; dup {
				t.Errorf("protected value %q is shared by %s and %s", v, prev, o.ID)
			}
			seen[v] = o.ID
		}
	}
}
