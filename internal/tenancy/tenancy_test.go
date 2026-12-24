package tenancy

import "testing"

func TestScopeAndSplit(t *testing.T) {
	for _, c := range []struct{ tenant, id, want string }{
		{"", "x", "x"}, {Default, "x", "x"}, {"acme", "x", "tenant/acme/x"},
		{"a/b", "x/y", "tenant/a%2Fb/x/y"}, // a slash in a tenant cannot reach another tenant's names
	} {
		got := Scope(c.tenant, c.id)
		tenant, bare, ok := Split(got)
		want := c.tenant
		if want == "" {
			want = Default
		}
		if got != c.want || !ok || tenant != want || bare != c.id {
			t.Errorf("%q/%q: %q -> %q %q %v", c.tenant, c.id, got, tenant, bare, ok)
		}
	}
	for _, bad := range []string{"tenant/", "tenant/acme", "tenant/acme/", "tenant//x", "tenant/default/x", "tenant/a%2fb/x", "tenant/%zz/x"} {
		if _, _, ok := Split(bad); ok {
			t.Errorf("%q accepted", bad)
		}
	}
}
