package model

import (
	"fmt"
	"sort"
	"strings"
	"sync"
)

// Inventory is a deduplicating, concurrency-safe collection of assets.
type Inventory struct {
	mu     sync.Mutex
	assets map[string]*Asset
}

func NewInventory() *Inventory { return &Inventory{assets: map[string]*Asset{}} }

func dedupKey(a Asset) string {
	if a.Identity != "" {
		return string(a.Kind) + "|id|" + a.Identity
	}
	keys := make([]string, 0, len(a.Props))
	for k := range a.Props {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	fmt.Fprintf(&b, "%s|%s|%s|%d|%s|%s|%s|%s", a.Kind, a.Name, a.Algorithm, a.KeySize, a.Curve, a.Usage, a.Context, a.Confidence)
	if a.Library != nil {
		fmt.Fprintf(&b, "|%s@%s", a.Library.Name, a.Library.Version)
	}
	for _, k := range keys {
		fmt.Fprintf(&b, "|%s=%s", k, a.Props[k])
	}
	return b.String()
}

// Add inserts an asset, merging its locations into an existing equal asset.
func (inv *Inventory) Add(a Asset) {
	key := dedupKey(a)
	inv.mu.Lock()
	defer inv.mu.Unlock()
	cur, ok := inv.assets[key]
	if !ok {
		c := a
		c.Locations = append([]Location(nil), a.Locations...)
		inv.assets[key] = &c
		return
	}
	for _, l := range a.Locations {
		dup := false
		for _, e := range cur.Locations {
			if e == l {
				dup = true
				break
			}
		}
		if !dup {
			cur.Locations = append(cur.Locations, l)
		}
	}
}

// Assets returns the inventory in a stable order.
func (inv *Inventory) Assets() []Asset {
	inv.mu.Lock()
	defer inv.mu.Unlock()
	keys := make([]string, 0, len(inv.assets))
	for k := range inv.assets {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]Asset, 0, len(keys))
	for _, k := range keys {
		a := *inv.assets[k]
		locs := append([]Location(nil), a.Locations...)
		sort.Slice(locs, func(i, j int) bool {
			if locs[i].Path != locs[j].Path {
				return locs[i].Path < locs[j].Path
			}
			return locs[i].Line < locs[j].Line
		})
		a.Locations = locs
		out = append(out, a)
	}
	return out
}
