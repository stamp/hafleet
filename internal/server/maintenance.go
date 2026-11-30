package server

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/stamp/hafleet/internal/server/store"
)

// EventRetention is how long update and backup events are kept.
const EventRetention = 90 * 24 * time.Hour

// MaintenanceConfig controls report pruning and database backups.
type MaintenanceConfig struct {
	ReportRetention time.Duration // reports older than this are pruned (latest per host kept)
	BackupDir       string        // empty disables backups
	BackupKeep      int           // number of backups to keep
	BackupEvery     time.Duration
}

const backupPrefix = "hafleet-"

// RunMaintenance prunes reports hourly and backs up the database on the
// configured schedule until ctx is cancelled.
func RunMaintenance(ctx context.Context, st store.Store, cfg MaintenanceConfig, log *slog.Logger) {
	if cfg.BackupEvery <= 0 {
		cfg.BackupEvery = 24 * time.Hour
	}
	prune := time.NewTicker(time.Hour)
	defer prune.Stop()
	backup := time.NewTicker(cfg.BackupEvery)
	defer backup.Stop()

	doPrune := func() {
		// Events feed the timelines and backup history: keep a quarter.
		if n, err := st.PruneEvents(ctx, time.Now().Add(-EventRetention)); err != nil {
			log.Error("prune events", "err", err)
		} else if n > 0 {
			log.Info("pruned events", "count", n)
		}
		if cfg.ReportRetention <= 0 {
			return
		}
		n, err := st.PruneReports(ctx, time.Now().Add(-cfg.ReportRetention))
		if err != nil {
			log.Error("prune reports", "err", err)
		} else if n > 0 {
			log.Info("pruned reports", "count", n)
		}
	}
	doBackup := func() {
		if cfg.BackupDir == "" {
			return
		}
		path, err := Backup(ctx, st, cfg.BackupDir, cfg.BackupKeep, time.Now())
		if err != nil {
			log.Error("database backup", "err", err)
			return
		}
		log.Info("database backup written", "path", path)
	}

	doPrune()
	if !hasRecentBackup(cfg.BackupDir, cfg.BackupEvery, time.Now()) {
		doBackup()
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-prune.C:
			doPrune()
		case <-backup.C:
			doBackup()
		}
	}
}

// Backup writes a new backup into dir and removes all but the newest keep.
func Backup(ctx context.Context, st store.Store, dir string, keep int, now time.Time) (string, error) {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return "", fmt.Errorf("create backup dir: %w", err)
	}
	path := filepath.Join(dir, backupPrefix+now.UTC().Format("20060102-150405")+".db")
	if err := st.Backup(ctx, path); err != nil {
		return "", err
	}
	if keep > 0 {
		backups, err := listBackups(dir)
		if err != nil {
			return path, err
		}
		for len(backups) > keep {
			if err := os.Remove(filepath.Join(dir, backups[0])); err != nil {
				return path, err
			}
			backups = backups[1:]
		}
	}
	return path, nil
}

// listBackups returns backup file names, oldest first (names sort by time).
func listBackups(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasPrefix(e.Name(), backupPrefix) && strings.HasSuffix(e.Name(), ".db") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	return names, nil
}

func hasRecentBackup(dir string, within time.Duration, now time.Time) bool {
	if dir == "" {
		return true
	}
	names, err := listBackups(dir)
	if err != nil || len(names) == 0 {
		return false
	}
	newest := strings.TrimSuffix(strings.TrimPrefix(names[len(names)-1], backupPrefix), ".db")
	t, err := time.Parse("20060102-150405", newest)
	return err == nil && now.Sub(t) < within
}
