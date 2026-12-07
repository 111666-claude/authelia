// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package session

import (
	"context"
	"slices"
	"time"
)

// revocationRepository mirrors the production backend semantics the revocation tests rely on: a Delete retains the
// record without its data until it would have expired (a tombstone), removes only the identifier from the username
// index rather than the whole index, and a Save against a tombstone is refused as superseded. The in-memory
// testRepository drops the record and the whole username index instead, which is fine for the strategies which don't
// depend on those guarantees but not for the listing and revocation tests.
type revocationRepository struct {
	data        map[string][]byte
	publicIDs   map[string]string
	usernames   map[string][]string
	expirations map[string]time.Duration
}

func newRevocationRepository() *revocationRepository {
	return &revocationRepository{
		data:        map[string][]byte{},
		publicIDs:   map[string]string{},
		usernames:   map[string][]string{},
		expirations: map[string]time.Duration{},
	}
}

func (r *revocationRepository) key(issuer, value string) string {
	return issuer + ":" + value
}

func (r *revocationRepository) StartupCheck() error {
	return nil
}

func (r *revocationRepository) GarbageCollection(_ context.Context) error {
	return nil
}

func (r *revocationRepository) GarbageCollectionFrequency(_ context.Context) time.Duration {
	return 0
}

func (r *revocationRepository) Get(_ context.Context, issuer, id string) (record Record, err error) {
	data, ok := r.data[r.key(issuer, id)]
	if !ok {
		return nil, nil
	}

	return NewRecordWithTTL(id, data, r.expirations[r.key(issuer, id)]), nil
}

func (r *revocationRepository) GetByPublicID(_ context.Context, issuer, pid string) (record Record, err error) {
	id, ok := r.publicIDs[r.key(issuer, pid)]
	if !ok {
		return nil, nil
	}

	data, ok := r.data[r.key(issuer, id)]
	if !ok {
		return nil, nil
	}

	return NewRecord(id, data), nil
}

func (r *revocationRepository) GetIDsByUsername(_ context.Context, issuer, username string) (ids []string, err error) {
	return slices.Clone(r.usernames[r.key(issuer, username)]), nil
}

func (r *revocationRepository) Save(_ context.Context, issuer, id, pid, username string, expiration time.Duration, data []byte) (err error) {
	key := r.key(issuer, id)

	// Refuse to restore a record which was destroyed, matching the production backends.
	if existing, ok := r.data[key]; ok && len(existing) == 0 {
		return ErrSessionSuperseded
	}

	r.data[key] = data
	r.expirations[key] = expiration
	r.publicIDs[r.key(issuer, pid)] = id

	if username != "" {
		usernameKey := r.key(issuer, username)
		if !slices.Contains(r.usernames[usernameKey], id) {
			r.usernames[usernameKey] = append(r.usernames[usernameKey], id)
		}
	}

	return nil
}

func (r *revocationRepository) SaveData(_ context.Context, issuer, id, _, _ string, expiration time.Duration, previous, data []byte) (err error) {
	key := r.key(issuer, id)

	existing, ok := r.data[key]
	if !ok || len(existing) == 0 {
		return ErrSessionSuperseded
	}

	if previous != nil && !slices.Equal(existing, previous) {
		return ErrSessionSuperseded
	}

	r.data[key] = data
	r.expirations[key] = expiration

	return nil
}

func (r *revocationRepository) Touch(_ context.Context, issuer, id, _, _ string, expiration time.Duration) (err error) {
	key := r.key(issuer, id)

	if _, ok := r.data[key]; !ok {
		return nil
	}

	if expiration > r.expirations[key] {
		r.expirations[key] = expiration
	}

	return nil
}

func (r *revocationRepository) Delete(_ context.Context, issuer, id, pid, username string) (err error) {
	key := r.key(issuer, id)

	// Retain the record without its data as a tombstone so a later save is refused.
	if _, ok := r.data[key]; ok {
		r.data[key] = []byte{}
	}

	delete(r.publicIDs, r.key(issuer, pid))

	if username != "" {
		usernameKey := r.key(issuer, username)
		r.usernames[usernameKey] = slices.DeleteFunc(r.usernames[usernameKey], func(value string) bool { return value == id })
	}

	return nil
}

func (r *revocationRepository) ChangeID(_ context.Context, issuer, oldID, id, pid, username string, expiration time.Duration, data []byte) (err error) {
	oldKey, key := r.key(issuer, oldID), r.key(issuer, id)

	existing, ok := r.data[oldKey]
	if !ok || len(existing) == 0 {
		return ErrSessionSuperseded
	}

	r.data[key] = data
	r.expirations[key] = expiration

	delete(r.data, oldKey)
	delete(r.expirations, oldKey)

	r.publicIDs[r.key(issuer, pid)] = id

	if username != "" {
		usernameKey := r.key(issuer, username)
		r.usernames[usernameKey] = append(slices.DeleteFunc(r.usernames[usernameKey], func(value string) bool { return value == oldID }), id)
	}

	return nil
}
