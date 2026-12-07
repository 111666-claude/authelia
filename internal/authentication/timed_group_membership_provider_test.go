// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package authentication

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type timedMembershipStubProvider struct {
	UserProvider

	details  *UserDetails
	extended *UserDetailsExtended
	err      error
}

func (s *timedMembershipStubProvider) GetDetails(string) (*UserDetails, error) {
	return s.details, s.err
}

func (s *timedMembershipStubProvider) GetDetailsCached(string) (*UserDetails, error) {
	return s.details, s.err
}

func (s *timedMembershipStubProvider) GetDetailsExtended(string) (*UserDetailsExtended, error) {
	return s.extended, s.err
}

func (s *timedMembershipStubProvider) GetDetailsExtendedCached(string) (*UserDetailsExtended, error) {
	return s.extended, s.err
}

type fakeGroupMembershipStore struct {
	groups []string
	err    error
}

func (f *fakeGroupMembershipStore) LoadActiveGroupNamesByUsername(_ context.Context, _ string, _ time.Time) ([]string, error) {
	return f.groups, f.err
}

func TestTimedGroupMembershipProviderMergesOverlayGroups(t *testing.T) {
	base := &UserDetails{Username: "auditor", Groups: []string{"review", "admins"}}
	stub := &timedMembershipStubProvider{details: base}
	store := &fakeGroupMembershipStore{groups: []string{"audit", "REVIEW"}}

	provider := NewTimedGroupMembershipProvider(stub, store)

	details, err := provider.GetDetails("auditor")
	require.NoError(t, err)

	// The case-insensitive duplicate "REVIEW" is de-duplicated against the backend spelling; the new overlay group is
	// appended while the backend order is preserved.
	assert.Equal(t, []string{"review", "admins", "audit"}, details.Groups)

	// The backend object returned by the wrapped provider is never mutated.
	assert.Equal(t, []string{"review", "admins"}, base.Groups)

	cached, err := provider.GetDetailsCached("auditor")
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{"review", "admins", "audit"}, cached.Groups)
}

func TestTimedGroupMembershipProviderExtendedMergesWithoutMutatingCacheObject(t *testing.T) {
	extended := &UserDetailsExtended{UserDetails: &UserDetails{Username: "reviewer", Groups: []string{"review"}}}
	stub := &timedMembershipStubProvider{extended: extended}
	store := &fakeGroupMembershipStore{groups: []string{"audit"}}

	provider := NewTimedGroupMembershipProvider(stub, store)

	for _, get := range []func(string) (*UserDetailsExtended, error){
		provider.GetDetailsExtended,
		provider.GetDetailsExtendedCached,
	} {
		details, err := get("reviewer")
		require.NoError(t, err)
		assert.ElementsMatch(t, []string{"review", "audit"}, details.Groups)
	}

	// The shared object the wrapped provider would hand to its cache must keep the backend groups only.
	assert.Equal(t, []string{"review"}, extended.Groups)
}

func TestTimedGroupMembershipProviderStoreFailureFallsBackToBackendGroups(t *testing.T) {
	base := &UserDetails{Username: "auditor", Groups: []string{"review"}}
	stub := &timedMembershipStubProvider{details: base}
	store := &fakeGroupMembershipStore{err: errors.New("sqlite is unavailable")}

	provider := NewTimedGroupMembershipProvider(stub, store)

	details, err := provider.GetDetails("auditor")
	require.NoError(t, err)
	assert.Equal(t, []string{"review"}, details.Groups)
}

func TestTimedGroupMembershipProviderPropagatesBackendError(t *testing.T) {
	stub := &timedMembershipStubProvider{err: ErrUserNotFound}
	provider := NewTimedGroupMembershipProvider(stub, &fakeGroupMembershipStore{})

	_, err := provider.GetDetails("ghost")
	require.ErrorIs(t, err, ErrUserNotFound)
}
