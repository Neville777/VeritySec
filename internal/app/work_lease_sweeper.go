package app

import (
	"context"
	"time"

	"go.uber.org/zap"
)

const workLeaseSweepInterval = time.Minute

// startWorkLeaseSweeper returns crashed agents' work items to their queues while
// the application is running. Claims are also reclaimed on read, so a missed
// sweep delays recovery but cannot strand work.
func (a *App) startWorkLeaseSweeper() {
	if a == nil || a.db == nil {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	a.workSweepCancel = cancel
	a.workSweepDone = make(chan struct{})
	go func() {
		defer close(a.workSweepDone)
		ticker := time.NewTicker(workLeaseSweepInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				a.sweepExpiredWork(ctx)
			}
		}
	}()
}

func (a *App) sweepExpiredWork(ctx context.Context) {
	if a == nil || a.db == nil || ctx.Err() != nil {
		return
	}
	reclaimed, err := a.db.SweepExpiredWorkItems()
	if err != nil {
		if ctx.Err() == nil {
			a.logger.Logger.Warn("work lease sweep failed", zap.Error(err))
		}
		return
	}
	if reclaimed > 0 {
		a.logger.Logger.Info("reclaimed expired work leases", zap.Int("items", reclaimed))
	}
}

func (a *App) stopWorkLeaseSweeper() {
	if a.workSweepCancel == nil {
		return
	}
	a.workSweepCancel()
	a.workSweepCancel = nil
	if a.workSweepDone != nil {
		select {
		case <-a.workSweepDone:
		case <-time.After(2 * time.Second):
		}
		a.workSweepDone = nil
	}
}
