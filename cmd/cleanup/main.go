package main

import (
	"errors"
	"flag"
	"fmt"
	"log"

	_ "github.com/go-sql-driver/mysql"
	"github.com/dominikschulz/vboxadm-go/internal/cleanup"
	"github.com/dominikschulz/vboxadm-go/internal/config"
	"github.com/dominikschulz/vboxadm-go/internal/database"
	"github.com/dominikschulz/vboxadm-go/internal/store"
)

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	configPath := flag.String("config", "", "Path to configuration file")
	flag.Parse()

	log.Println("vboxadm-cleanup starting...")

	cfg, err := config.FindAndLoad(*configPath)
	if err != nil {
		return fmt.Errorf("loading configuration: %w", err)
	}

	if cfg.Cleanup.BaseDir == "" {
		return errors.New("'cleanup.basedir' is not set in config.yml")
	}

	db, err := database.InitDB(cfg)
	if err != nil {
		return fmt.Errorf("initializing database: %w", err)
	}
	defer db.Close()

	st := store.New(db)
	cleaner, err := cleanup.New(
		st,
		cfg.Cleanup.BaseDir,
		cfg.Cleanup.Blacklist,
		cfg.Cleanup.Delete,
		cleanup.WithVacationNotifyTTLDays(cfg.Cleanup.VacationNotifyTTLDays),
		cleanup.WithLogRetentionDays(cfg.Cleanup.LogRetentionDays),
	)
	if err != nil {
		return fmt.Errorf("creating cleaner: %w", err)
	}

	if err := cleaner.Run(); err != nil {
		return fmt.Errorf("cleanup process failed: %w", err)
	}

	log.Println("vboxadm-cleanup finished successfully.")
	return nil
}
