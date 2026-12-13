package database

import (
	"context"
	"database/sql"
	"fmt"
	"log"
	"time"

	_ "github.com/go-sql-driver/mysql" // Register MySQL/MariaDB database/sql driver.
	"github.com/dominikschulz/vboxadm-go/internal/config"
)

// ConfigurePool applies sane connection pool limits from cfg (falling back to safe defaults).
func ConfigurePool(db *sql.DB, cfg config.DSNConfig) {
	maxOpen := cfg.MaxOpenConns
	if maxOpen <= 0 {
		maxOpen = 25
	}
	maxIdle := cfg.MaxIdleConns
	if maxIdle <= 0 {
		maxIdle = 10
	}
	if maxIdle > maxOpen {
		maxIdle = maxOpen
	}
	maxLife := time.Duration(cfg.ConnMaxLifetimeMinutes) * time.Minute
	if maxLife <= 0 {
		maxLife = 30 * time.Minute
	}
	db.SetMaxOpenConns(maxOpen)
	db.SetMaxIdleConns(maxIdle)
	db.SetConnMaxLifetime(maxLife)
}

// InitDB initializes the database connection.
func InitDB(cfg *config.Config) (*sql.DB, error) {
	log.Println("Initializing database connection...")

	if cfg.Database.AutoMigrate {
		log.Println("Auto-migration is enabled, running migrations...")
		if err := RunMigrations(cfg); err != nil {
			return nil, fmt.Errorf("running migrations: %w", err)
		}
		log.Println("Migrations completed successfully")
	} else {
		// Check database schema version
		log.Println("Checking database schema version...")
		if err := checkDatabaseSchema(cfg); err != nil {
			return nil, fmt.Errorf("checking database schema: %w", err)
		}
		log.Println("Database schema is up-to-date")
	}

	var err error
	dbConn, err := sql.Open("mysql", cfg.Database.DSN())
	if err != nil {
		return nil, fmt.Errorf("opening database: %w", err)
	}
	ConfigurePool(dbConn, cfg.Database)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err = dbConn.PingContext(ctx); err != nil {
		return nil, fmt.Errorf("pinging database: %w", err)
	}

	log.Println("Database connection established")

	log.Println("Database initialized successfully")

	return dbConn, nil
}
