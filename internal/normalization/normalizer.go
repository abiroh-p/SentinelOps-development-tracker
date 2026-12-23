package normalization

import (
	"time"

	"github.com/abiroh-p/SentinelOps-development-tracker/internal/event"
)

type Normalizer interface {
	Source() string

	Normalize(
		raw []byte,
		receivedAt time.Time,
	) (event.Event, error)
}
