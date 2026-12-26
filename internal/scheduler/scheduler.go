// Package scheduler requests scans when a source's schedule is due. Ilune never
// runs a scan itself. Each scanner that may scan the source gets the request in
// the reply to its next ping or upload.
//
// Only one control plane runs the scheduler at a time. It records a heartbeat
// for the health page.
package scheduler

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/ilunesec/ilune/internal/access"
	"github.com/ilunesec/ilune/internal/ingest"
	"github.com/ilunesec/ilune/internal/store"
	"github.com/ilunesec/ilune/internal/store/db"
)

// Defaults for Config.
const (
	defaultHeartbeat = 20 * time.Second
	defaultTick      = time.Minute
)

// actor is the name in the audit log.
const actor = "scheduler"

// Config configures the scheduler. Zero durations use the defaults.
type Config struct {
	Store     *store.Store
	Workspace uuid.UUID
	Logger    *slog.Logger
	// Heartbeat is how often the scheduler records that it is running.
	Heartbeat time.Duration
	// Tick is how often it looks for sources that are due.
	Tick time.Duration
}

func (c Config) withDefaults() Config {
	if c.Heartbeat == 0 {
		c.Heartbeat = defaultHeartbeat
	}
	if c.Tick == 0 {
		c.Tick = defaultTick
	}
	if c.Logger == nil {
		c.Logger = slog.Default()
	}
	return c
}

// Run runs the scheduler until ctx ends. It waits while another control plane
// is running it.
func Run(ctx context.Context, config Config) error {
	s := &scheduler{Config: config.withDefaults(), skipped: map[uuid.UUID]time.Time{}}
	waiting := false
	for {
		waiting = s.serveWhileLocked(ctx, waiting)
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(s.Heartbeat):
		}
	}
}

type scheduler struct {
	Config
	// skipped is when a skip was last recorded for each busy source, so that it
	// is recorded once per interval and not on every tick.
	skipped map[uuid.UUID]time.Time
}

// serveWhileLocked runs the scheduler if it gets the lock. The result says
// whether it is waiting, so that waiting is logged only once.
func (s *scheduler) serveWhileLocked(ctx context.Context, waiting bool) bool {
	lock, err := s.Store.TryLock(ctx, store.SchedulerLockKey)
	switch {
	case errors.Is(err, store.ErrLockHeld):
		if !waiting {
			s.Logger.Info("another control plane runs the scheduler; waiting for it to stop")
		}
		return true
	case err != nil:
		if ctx.Err() == nil {
			s.Logger.Error("take the scheduler lock", "error", err)
		}
		return false
	}
	defer func() {
		if err := lock.Release(context.WithoutCancel(ctx)); err != nil && ctx.Err() == nil {
			s.Logger.Error("release the scheduler lock", "error", err)
		}
	}()
	s.loop(ctx, lock)
	return false
}

func (s *scheduler) loop(ctx context.Context, lock *store.Lock) {
	instance, started := uuid.New(), time.Now()
	beat, tick := time.NewTicker(s.Heartbeat), time.NewTicker(s.Tick)
	defer beat.Stop()
	defer tick.Stop()
	if !s.heartbeat(ctx, lock, instance, started) {
		return
	}
	s.schedule(ctx)
	s.purge(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-beat.C:
			if !s.heartbeat(ctx, lock, instance, started) {
				return
			}
		case <-tick.C:
			s.schedule(ctx)
			s.purge(ctx)
		}
	}
}

// heartbeat checks that the lock is still held, then records a heartbeat. It
// returns false if the lock is lost.
func (s *scheduler) heartbeat(
	ctx context.Context, lock *store.Lock, instance uuid.UUID, started time.Time,
) bool {
	if err := lock.Check(ctx); err != nil {
		if ctx.Err() == nil {
			s.Logger.Error("the scheduler lock is gone; scheduling stops until it is taken again",
				"error", err)
		}
		return false
	}
	err := s.Store.InWorkspace(ctx, s.Workspace, func(q *db.Queries) error {
		return q.Heartbeat(ctx, db.HeartbeatParams{
			WorkspaceID: s.Workspace, Instance: instance, StartedAt: started,
		})
	})
	if err != nil && ctx.Err() == nil {
		s.Logger.Error("record the scheduler heartbeat", "error", err)
	}
	return true
}

// schedule cancels requests for sources that are disabled or past their end
// date, then requests a scan for each due source. A source that is busy is
// skipped, and the skip is recorded. A missed tick is not made up.
func (s *scheduler) schedule(ctx context.Context) {
	err := s.Store.InWorkspace(ctx, s.Workspace, func(q *db.Queries) error {
		return q.CancelUnscannedScanRequests(ctx)
	})
	if err != nil && ctx.Err() == nil {
		s.Logger.Error("cancel the requests of sources that are not scanned", "error", err)
	}
	sources, err := s.dueSources(ctx)
	if err != nil {
		if ctx.Err() == nil {
			s.Logger.Error("find sources due for a scheduled scan", "error", err)
		}
		return
	}
	for _, source := range sources {
		err := s.Store.InWorkspace(ctx, s.Workspace, func(q *db.Queries) error {
			return s.scheduleOne(ctx, q, source)
		})
		if err != nil && ctx.Err() == nil {
			s.Logger.Error("request a scheduled scan", "source", source.Name, "error", err)
		}
	}
}

func (s *scheduler) dueSources(ctx context.Context) ([]db.ScheduledSourcesRow, error) {
	var sources []db.ScheduledSourcesRow
	err := s.Store.InWorkspace(ctx, s.Workspace, func(q *db.Queries) error {
		var err error
		sources, err = q.ScheduledSources(ctx)
		return err
	})
	return slices.DeleteFunc(sources, func(source db.ScheduledSourcesRow) bool {
		return !source.Due
	}), err
}

func (s *scheduler) scheduleOne(
	ctx context.Context, q *db.Queries, source db.ScheduledSourcesRow,
) error {
	busy, err := Busy(ctx, q, source.ID)
	if errors.Is(err, ErrNoSource) {
		return nil
	}
	if err != nil {
		return err
	}
	event := access.Event{
		Action: "scan.scheduled", Target: source.ID.String(), Outcome: access.OutcomeSucceeded,
		Detail: map[string]any{"source": source.Name},
	}
	if busy != "" {
		interval := time.Duration(source.ScheduleIntervalHours) * time.Hour
		if last, ok := s.skipped[source.ID]; ok && time.Since(last) < interval {
			return nil
		}
		s.skipped[source.ID] = time.Now()
		event.Outcome = access.OutcomeDenied
		event.Detail["reason"] = busy
	} else {
		delete(s.skipped, source.ID)
		opened, err := q.OpenSourceScanRequests(ctx, db.OpenSourceScanRequestsParams{
			RequestedBy: actor, Trigger: "scheduled", SourceID: source.ID,
		})
		if err != nil {
			return err
		}
		scanners := make([]string, 0, len(opened))
		for _, request := range opened {
			scanners = append(scanners, request.ScannerID.String())
		}
		event.Detail["scanners"] = scanners
	}
	return access.Record(ctx, q, access.Principal{
		Workspace: s.Workspace, Kind: access.KindSystem, Name: actor,
	}, event)
}

const purgeBatch = 5000

// purgeBudget is how long one tick may spend purging. It is half a heartbeat,
// but at least a second so that one batch can finish. The scheduler only counts
// as not responding after a minute without a heartbeat.
func purgeBudget(heartbeat time.Duration) time.Duration {
	return max(heartbeat/2, time.Second)
}

// purge deletes the data that administrators asked to purge, oldest request
// first. It stops after purgeBudget, so that it does not delay the heartbeat. A
// batch that is cut short is rolled back and continued on the next tick. If one
// source fails, the others still run.
func (s *scheduler) purge(parent context.Context) {
	ctx, cancel := context.WithTimeout(parent, purgeBudget(s.Heartbeat))
	defer cancel()
	var requested []db.PurgeRequestedSourcesRow
	err := s.Store.InWorkspace(ctx, s.Workspace, func(q *db.Queries) error {
		var err error
		requested, err = q.PurgeRequestedSources(ctx)
		return err
	})
	if err != nil {
		if ctx.Err() == nil {
			s.Logger.Error("find the sources to purge", "error", err)
		}
		return
	}
	for _, source := range requested {
		if ctx.Err() != nil {
			return
		}
		s.purgeOne(ctx, source)
	}
}

func (s *scheduler) purgeOne(ctx context.Context, source db.PurgeRequestedSourcesRow) {
	for {
		if ctx.Err() != nil {
			return
		}
		done, err := s.Store.PurgeBatch(ctx, s.Workspace, source.ID, purgeBatch,
			func(q *db.Queries) error { return s.auditPurged(ctx, q, source) })
		if err != nil {
			if ctx.Err() == nil {
				s.Logger.Error("purge a deleted source", "source", source.Name, "error", err)
			}
			return
		}
		if done {
			return
		}
	}
}

func (s *scheduler) auditPurged(
	ctx context.Context, q *db.Queries, source db.PurgeRequestedSourcesRow,
) error {
	return access.Record(ctx, q, access.Principal{
		Workspace: s.Workspace, Kind: access.KindSystem, Name: actor,
	}, access.Event{
		Action: "source.purged", Target: source.ID.String(), Outcome: access.OutcomeSucceeded,
		Detail: map[string]any{"name": source.Name, "requested_by": source.PurgeRequestedBy.String},
	})
}

// ErrNoSource means that the source does not exist or was deleted.
var ErrNoSource = errors.New("no such source")

// Busy locks the source and returns why a scan cannot be requested now:
//
//   - it is disabled or past its end date
//   - it has an unfinished run
//   - it has an open request
//
// It returns "" if a scan can be requested. An abandoned upload is marked as
// failed first, so that it does not block the source forever. q must be in a
// transaction for the source's workspace.
func Busy(ctx context.Context, q *db.Queries, source uuid.UUID) (string, error) {
	notScanned, err := lockSource(ctx, q, source)
	if err != nil {
		return "", err
	}
	if err := ingest.FailAbandonedRuns(ctx, q, source); err != nil {
		return "", err
	}
	if notScanned != nil {
		return notScanned.Error(), nil
	}
	if _, err := q.ActiveRun(ctx, source); err == nil {
		return "the source has an unfinished run", nil
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return "", fmt.Errorf("find an unfinished run of %s: %w", source, err)
	}
	if _, err := q.OpenRequestOfSource(ctx, source); err == nil {
		return "the source already has a scan requested; cancel it or wait for a scanner " +
			"to upload it", nil
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return "", fmt.Errorf("find an open request of %s: %w", source, err)
	}
	return "", nil
}

// lockSource locks the source. notScanned is set if it is disabled or past its
// end date.
func lockSource(
	ctx context.Context, q *db.Queries, source uuid.UUID,
) (notScanned, err error) {
	locked, err := q.LockSource(ctx, source)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return nil, ErrNoSource
	case err != nil:
		return nil, fmt.Errorf("lock source %s: %w", source, err)
	case !locked.Enabled:
		return access.ErrSourceDisabled, nil
	case locked.Ended:
		return access.ErrSourceEnded, nil
	}
	return nil, nil
}
