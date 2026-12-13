package session

import (
	"sort"
	"sync"
	"time"
)

// InMemoryStore holds sessions in memory keyed by SHA-256(token). Safe for concurrent use.
type InMemoryStore struct {
	mutex sync.RWMutex
	data  map[string]SessionData
}

// NewInMemoryStore constructs a new in-memory store.
func NewInMemoryStore() *InMemoryStore {
	return &InMemoryStore{
		data: make(map[string]SessionData),
	}
}

func (s *InMemoryStore) GenerateSessionID() (string, error) {
	return generateRawToken()
}

// Create stores a new session keyed by SHA-256(token) and returns the raw session token.
func (s *InMemoryStore) Create(sess SessionData) (string, error) {
	rawToken, err := s.GenerateSessionID()
	if err != nil {
		return "", err
	}
	now := time.Now().UTC()
	if sess.CreatedAt.IsZero() {
		sess.CreatedAt = now
	}
	if sess.LastSeenAt.IsZero() {
		sess.LastSeenAt = now
	}
	if sess.ExpiresAt.IsZero() {
		sess.ExpiresAt = now.Add(DefaultSessionTTL)
	}
	idHash := HashToken(rawToken)
	sess.IDHash = idHash
	sess.IsAdmin = sess.IsSiteAdmin || sess.IsDomainAdmin
	if sess.TOTPEnrollSecret != "" {
		enc, err := encryptEnrollSecret(sess.TOTPEnrollSecret)
		if err != nil {
			return "", err
		}
		sess.TOTPEnrollSecret = enc
	}

	s.mutex.Lock()
	s.data[idHash] = sess
	s.mutex.Unlock()
	return rawToken, nil
}

func (s *InMemoryStore) Get(sessionID string) (SessionData, bool) {
	idHash := HashToken(sessionID)
	s.mutex.RLock()
	sess, ok := s.data[idHash]
	s.mutex.RUnlock()
	if !ok {
		return SessionData{}, false
	}
	sess.IsAdmin = sess.IsSiteAdmin || sess.IsDomainAdmin
	sess.IDHash = idHash
	if sess.TOTPEnrollSecret != "" {
		if plain, err := decryptEnrollSecret(sess.TOTPEnrollSecret); err == nil {
			sess.TOTPEnrollSecret = plain
		} else {
			sess.TOTPEnrollSecret = ""
			sess.TOTPEnrollSecretExpiresAt = time.Time{}
		}
	}
	return sess, true
}

func (s *InMemoryStore) Delete(sessionID string) error {
	idHash := HashToken(sessionID)
	s.mutex.Lock()
	delete(s.data, idHash)
	s.mutex.Unlock()
	return nil
}

func (s *InMemoryStore) DeleteByUserID(userID int) error {
	s.mutex.Lock()
	for k, v := range s.data {
		if v.UserID == userID {
			delete(s.data, k)
		}
	}
	s.mutex.Unlock()
	return nil
}

func (s *InMemoryStore) DeleteByUserIDExcept(userID int, keepSessionIDHash string) error {
	s.mutex.Lock()
	for k, v := range s.data {
		if v.UserID == userID && k != keepSessionIDHash {
			delete(s.data, k)
		}
	}
	s.mutex.Unlock()
	return nil
}

func (s *InMemoryStore) DeleteByHash(userID int, sessionIDHash string) error {
	s.mutex.Lock()
	if v, ok := s.data[sessionIDHash]; ok && v.UserID == userID {
		delete(s.data, sessionIDHash)
	}
	s.mutex.Unlock()
	return nil
}

func (s *InMemoryStore) ListByUserID(userID int) ([]SessionData, error) {
	now := time.Now()
	s.mutex.RLock()
	var out []SessionData
	for k, v := range s.data {
		if v.UserID == userID && !v.IsPre2FA && now.Before(v.ExpiresAt) {
			cp := v
			cp.IDHash = k
			cp.TOTPEnrollSecret = ""
			out = append(out, cp)
		}
	}
	s.mutex.RUnlock()
	sort.Slice(out, func(i, j int) bool {
		if !out[i].LastSeenAt.Equal(out[j].LastSeenAt) {
			return out[i].LastSeenAt.After(out[j].LastSeenAt)
		}
		return out[i].CreatedAt.After(out[j].CreatedAt)
	})
	return out, nil
}

func (s *InMemoryStore) UpdateLastSeen(sessionID string, lastSeen time.Time) error {
	idHash := HashToken(sessionID)
	s.mutex.Lock()
	defer s.mutex.Unlock()
	sess, ok := s.data[idHash]
	if !ok {
		return ErrSessionNotFound
	}
	sess.LastSeenAt = lastSeen
	s.data[idHash] = sess
	return nil
}

func (s *InMemoryStore) UpdateStepUp(sessionID string, stepUpAt time.Time, authMethods []string) error {
	idHash := HashToken(sessionID)
	s.mutex.Lock()
	defer s.mutex.Unlock()
	sess, ok := s.data[idHash]
	if !ok {
		return ErrSessionNotFound
	}
	sess.StepUpAt = stepUpAt
	if len(authMethods) > 0 {
		sess.AuthMethods = MergeAuthMethods(sess.AuthMethods, authMethods)
	}
	s.data[idHash] = sess
	return nil
}

func (s *InMemoryStore) UpdateSessionPrivileges(sessionID string, domainID int, email string, siteAdmin, domainAdmin bool) error {
	idHash := HashToken(sessionID)
	s.mutex.Lock()
	defer s.mutex.Unlock()
	sess, ok := s.data[idHash]
	if !ok {
		return ErrSessionNotFound
	}
	sess.DomainID = domainID
	sess.Email = email
	sess.IsSiteAdmin = siteAdmin
	sess.IsDomainAdmin = domainAdmin
	sess.IsAdmin = siteAdmin || domainAdmin
	s.data[idHash] = sess
	return nil
}

func (s *InMemoryStore) ClearRequires2FASetup(sessionID string) error {
	idHash := HashToken(sessionID)
	s.mutex.Lock()
	defer s.mutex.Unlock()
	sess, ok := s.data[idHash]
	if !ok {
		return ErrSessionNotFound
	}
	sess.Requires2FASetup = false
	s.data[idHash] = sess
	return nil
}

func (s *InMemoryStore) IncrementPre2FAAttempts(sessionID string) (int, error) {
	idHash := HashToken(sessionID)
	s.mutex.Lock()
	defer s.mutex.Unlock()
	sess, ok := s.data[idHash]
	if !ok || !sess.IsPre2FA {
		return 0, ErrSessionNotFound
	}
	sess.Pre2FAAttempts++
	s.data[idHash] = sess
	return sess.Pre2FAAttempts, nil
}

func (s *InMemoryStore) UpdateTOTPSecret(sessionID, secret string, expiresAt time.Time) error {
	idHash := HashToken(sessionID)
	enc, err := encryptEnrollSecret(secret)
	if err != nil {
		return err
	}
	s.mutex.Lock()
	defer s.mutex.Unlock()
	sess, ok := s.data[idHash]
	if !ok {
		return ErrSessionNotFound
	}
	sess.TOTPEnrollSecret = enc
	sess.TOTPEnrollSecretExpiresAt = expiresAt
	s.data[idHash] = sess
	return nil
}

func (s *InMemoryStore) ClearTOTPSecret(sessionID string) error {
	idHash := HashToken(sessionID)
	s.mutex.Lock()
	defer s.mutex.Unlock()
	sess, ok := s.data[idHash]
	if !ok {
		return ErrSessionNotFound
	}
	sess.TOTPEnrollSecret = ""
	sess.TOTPEnrollSecretExpiresAt = time.Time{}
	s.data[idHash] = sess
	return nil
}
