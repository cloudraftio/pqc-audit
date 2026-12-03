// Package scanner defines the scanner contract and runs scanners.
package scanner

import (
	"context"
	"fmt"
	"sync"

	"github.com/cloudraftio/pqc-audit/internal/model"
)

// Scanner discovers cryptographic assets in one target. emit and gap are
// safe to call from several goroutines. A returned error means the target
// could not be scanned at all; partial problems are reported through gap.
type Scanner interface {
	Name() string
	Scan(ctx context.Context, emit func(model.Asset), gap func(model.Gap)) error
}

// safeScan converts a panic inside a scanner (for example a parser fed a
// hostile certificate by a remote server) into an error for that target.
func safeScan(ctx context.Context, s Scanner, emit func(model.Asset), gap func(model.Gap)) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("internal error (please report): %v", r)
		}
	}()
	return s.Scan(ctx, emit, gap)
}

// Run executes the scanners in order. A scanner that fails does not stop
// the others; its error is recorded as a gap and reported in failed.
func Run(ctx context.Context, scanners []Scanner) (inv *model.Inventory, gaps []model.Gap, failed bool) {
	inv = model.NewInventory()
	var mu sync.Mutex
	addGap := func(g model.Gap) {
		mu.Lock()
		gaps = append(gaps, g)
		mu.Unlock()
	}
	for _, s := range scanners {
		if err := safeScan(ctx, s, inv.Add, addGap); err != nil {
			failed = true
			addGap(model.Gap{Target: s.Name(), Message: "scan failed: " + err.Error()})
		}
	}
	return inv, gaps, failed
}
