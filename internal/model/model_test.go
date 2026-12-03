package model

import (
	"sync"
	"testing"
)

func TestParseSeverity(t *testing.T) {
	for in, want := range map[string]Severity{"info": Info, "LOW": Low, " medium ": Medium, "high": High, "critical": Critical} {
		got, err := ParseSeverity(in)
		if err != nil || got != want {
			t.Errorf("ParseSeverity(%q) = %v, %v; want %v", in, got, err, want)
		}
	}
	if _, err := ParseSeverity("severe"); err == nil {
		t.Error("expected error for unknown severity")
	}
}

func TestInventoryDedupMergesLocations(t *testing.T) {
	inv := NewInventory()
	a := Asset{Kind: KindCertificate, Algorithm: "RSA", Identity: "abc", Locations: []Location{{Type: LocFile, Path: "/b"}}}
	b := a
	b.Locations = []Location{{Type: LocFile, Path: "/a"}}
	inv.Add(a)
	inv.Add(b)
	inv.Add(a)
	inv.Add(Asset{Kind: KindAlgorithm, Algorithm: "MD5", Locations: []Location{{Type: LocFile, Path: "/x", Line: 3}}})
	inv.Add(Asset{Kind: KindAlgorithm, Algorithm: "MD5", Locations: []Location{{Type: LocFile, Path: "/x", Line: 9}}})
	got := inv.Assets()
	if len(got) != 2 {
		t.Fatalf("want 2 assets, got %d", len(got))
	}
	for _, g := range got {
		if len(g.Locations) != 2 {
			t.Errorf("%s: want 2 locations, got %v", g.Algorithm, g.Locations)
		}
	}
	if got[1].Locations[0].Path != "/a" {
		t.Errorf("locations not sorted: %v", got[1].Locations)
	}
}

func TestInventoryConcurrentAdd(t *testing.T) {
	inv := NewInventory()
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			inv.Add(Asset{Kind: KindAlgorithm, Algorithm: "RSA", Locations: []Location{{Path: "/f", Line: i + 1}}})
		}(i)
	}
	wg.Wait()
	got := inv.Assets()
	if len(got) != 1 || len(got[0].Locations) != 50 {
		t.Fatalf("want 1 asset with 50 locations, got %d assets", len(got))
	}
}
