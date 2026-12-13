package auditlog

import (
	"context"
	"database/sql"
	"encoding/json"
	"log"

	"github.com/dominikschulz/vboxadm-go/internal/session"
	"github.com/dominikschulz/vboxadm-go/internal/store"
)

// Logger provides a service for creating audit log entries.
type Logger struct {
	store store.LogStore
}

// New creates a new Logger service backed by a SQL database connection.
func New(db *sql.DB) *Logger {
	return NewWithStore(store.New(db))
}

// NewWithStore creates a new Logger service backed by a LogStore.
func NewWithStore(st store.LogStore) *Logger {
	return &Logger{store: st}
}

// Log records a change in the database.
// It automatically gets the actor's ID from the request context.
// stateBefore and stateAfter are expected to be structs that can be marshaled to JSON.
func (l *Logger) Log(ctx context.Context, action, targetType string, targetID int, stateBefore, stateAfter any) {
	var actorID int
	actor, ok := session.GetUserFromContext(ctx)
	if ok {
		actorID = actor.UserID
	} else if action != "recover-password" {
		log.Printf("ERROR: Could not get user from context for audit logging: action %s not logged", action)
		return
	}

	var beforeJSON, afterJSON []byte
	var err error

	if stateBefore != nil {
		beforeJSON, err = json.MarshalIndent(stateBefore, "", "  ")
		if err != nil {
			log.Printf("ERROR: Failed to marshal state_before for audit log: %v", err)
			return
		}
	}

	if stateAfter != nil {
		afterJSON, err = json.MarshalIndent(stateAfter, "", "  ")
		if err != nil {
			log.Printf("ERROR: Failed to marshal state_after for audit log: %v", err)
			return
		}
	}

	if err := l.store.InsertAuditLog(ctx, actorID, action, targetType, targetID, string(beforeJSON), string(afterJSON)); err != nil {
		log.Printf("ERROR: Failed to insert audit log entry: %v", err)
	}
}
