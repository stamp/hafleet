// Package collect defines collectors that fill in parts of a report.
package collect

import (
	"context"

	"github.com/stamp/hafleet/internal/report"
)

// Collector adds its findings to r. A collector that fails returns an
// error; the agent records it in the report and still sends the rest.
type Collector interface {
	Name() string
	Collect(ctx context.Context, r *report.Report) error
}
