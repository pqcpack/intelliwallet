package server

import (
	"context"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5"
)

// OutboxRelay publishes committed outbox rows to JetStream in id order. If NATS is unavailable
// rows simply remain unpublished (visible as backlog) and are relayed after recovery.
type OutboxRelay struct {
	db        *DB
	bus       *Bus
	log       *slog.Logger
	wake      chan struct{}
	batchSize int
	retention time.Duration
}

// NewOutboxRelay creates a relay.
func NewOutboxRelay(db *DB, bus *Bus, log *slog.Logger) *OutboxRelay {
	return &OutboxRelay{db: db, bus: bus, log: log, wake: make(chan struct{}, 1), batchSize: 256, retention: 24 * time.Hour}
}

// Wake requests an immediate relay pass (non-blocking).
func (r *OutboxRelay) Wake() {
	select {
	case r.wake <- struct{}{}:
	default:
	}
}

// Run relays until ctx is cancelled.
func (r *OutboxRelay) Run(ctx context.Context) {
	tick := time.NewTicker(500 * time.Millisecond)
	prune := time.NewTicker(time.Hour)
	defer tick.Stop()
	defer prune.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-r.wake:
		case <-tick.C:
		case <-prune.C:
			_, _ = r.db.Pool.Exec(ctx, `DELETE FROM outbox WHERE published_at IS NOT NULL AND published_at < now() - make_interval(secs => $1)`, r.retention.Seconds())
			continue
		}
		for ctx.Err() == nil {
			n, err := r.FlushOnce(ctx)
			if err != nil {
				r.log.Debug("outbox relay paused", "err", err)
				break
			}
			if n < r.batchSize {
				break
			}
		}
	}
}

// FlushOnce publishes up to one batch. Rows are locked (SKIP LOCKED) so several server
// instances can relay concurrently without double-publishing in the same instant.
func (r *OutboxRelay) FlushOnce(ctx context.Context) (int, error) {
	if !r.bus.Connected() {
		return 0, errNATSDown
	}
	if err := r.bus.EnsureStreams(ctx); err != nil {
		return 0, err
	}
	published := 0
	err := r.db.WithSystemTx(ctx, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id, subject, msg_id, payload FROM outbox WHERE published_at IS NULL ORDER BY id LIMIT $1 FOR UPDATE SKIP LOCKED`, r.batchSize)
		if err != nil {
			return err
		}
		type item struct {
			id      int64
			subject string
			msgID   string
			payload []byte
		}
		var items []item
		for rows.Next() {
			var it item
			if err := rows.Scan(&it.id, &it.subject, &it.msgID, &it.payload); err != nil {
				rows.Close()
				return err
			}
			items = append(items, it)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		var done []int64
		var pubErr error
		for _, it := range items {
			pctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			pubErr = r.bus.Publish(pctx, it.subject, it.msgID, it.payload)
			cancel()
			if pubErr != nil {
				_, _ = tx.Exec(ctx, `UPDATE outbox SET attempts=attempts+1, last_error=$2 WHERE id=$1`, it.id, pubErr.Error())
				break // preserve order; retry from here on the next pass
			}
			done = append(done, it.id)
		}
		if len(done) > 0 {
			if _, err := tx.Exec(ctx, `UPDATE outbox SET published_at=now(), attempts=attempts+1, last_error='' WHERE id = ANY($1)`, done); err != nil {
				return err
			}
		}
		published = len(done)
		if pubErr != nil && published == 0 {
			return nil // commit attempt counters; report below
		}
		return nil
	})
	return published, err
}

// OutboxBacklog returns the unpublished count and the age of the oldest unpublished row.
func (r *OutboxRelay) OutboxBacklog(ctx context.Context) (int64, time.Duration, error) {
	var n int64
	var oldest *time.Time
	err := r.db.Pool.QueryRow(ctx, `SELECT COUNT(1), MIN(created_at) FROM outbox WHERE published_at IS NULL`).Scan(&n, &oldest)
	if err != nil || oldest == nil {
		return n, 0, err
	}
	return n, time.Since(*oldest), nil
}

type sentinelErr string

func (e sentinelErr) Error() string { return string(e) }

const errNATSDown = sentinelErr("NATS not connected")
