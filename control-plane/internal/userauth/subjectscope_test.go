package userauth

import "testing"

func TestScopeAllowsIsDenyByDefault(t *testing.T) {
	if ScopeAllows(nil, "WORKLOAD_LIFECYCLE", "w1") {
		t.Fatal("a nil scope must grant nothing")
	}
	if ScopeAllows([]string{}, "WORKLOAD_LIFECYCLE", "w1") {
		t.Fatal("an empty scope must grant nothing")
	}
}

func TestScopeAllowsTheWildcardOnlyWhenListed(t *testing.T) {
	if !ScopeAllows([]string{WildcardScope}, "WORKLOAD_LIFECYCLE", "w1") {
		t.Fatal("the wildcard must grant every subject")
	}
	if !ScopeAllows([]string{WildcardScope}, "PROVIDER_ATTESTED", "p:w2") {
		t.Fatal("the wildcard must grant every subject type")
	}
}

func TestScopeAllowsOneSubject(t *testing.T) {
	scope := []string{"WORKLOAD_LIFECYCLE:w1"}
	if !ScopeAllows(scope, "WORKLOAD_LIFECYCLE", "w1") {
		t.Fatal("the scoped subject must be allowed")
	}
	if ScopeAllows(scope, "WORKLOAD_LIFECYCLE", "w2") {
		t.Fatal("another subject of the same type must be refused")
	}
	if ScopeAllows(scope, "PROVIDER_ATTESTED", "w1") {
		t.Fatal("the same id under another subject type must be refused")
	}
}

func TestScopeAllowsAWholeSubjectType(t *testing.T) {
	scope := []string{"PROVIDER_ATTESTED"}
	if !ScopeAllows(scope, "PROVIDER_ATTESTED", "prov:w1") || !ScopeAllows(scope, "PROVIDER_ATTESTED", "prov2:w9") {
		t.Fatal("a type entry must allow every subject of that type")
	}
	if ScopeAllows(scope, "WORKLOAD_LIFECYCLE", "w1") {
		t.Fatal("a type entry must not allow another type")
	}
}

func TestScopeIdsMayContainColons(t *testing.T) {
	scope := []string{"PROVIDER_ATTESTED:prov:w1"}
	if !ScopeAllows(scope, "PROVIDER_ATTESTED", "prov:w1") {
		t.Fatal("a provider-attested id contains a colon and must still match exactly")
	}
	if ScopeAllows(scope, "PROVIDER_ATTESTED", "prov:w2") {
		t.Fatal("a different provider-attested id must be refused")
	}
}
