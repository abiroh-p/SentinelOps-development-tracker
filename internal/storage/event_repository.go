package storage

import (
	"context"

	"github.com/abiroh-p/SentinelOps-development-tracker/internal/event"
)

type EventRepository interface {
	Save(ctx context.Context, e event.Event) (bool, error)
}
