// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package authentication

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/authelia/authelia/v4/internal/logging"
)

// GroupMembershipStore is the storage capability required to resolve administrator managed group memberships which
// may carry an expiry. It is implemented by the storage provider and kept as a narrow interface here so the
// authentication package does not depend on the storage package.
type GroupMembershipStore interface {
	// LoadActiveGroupNamesByUsername returns the group names of the user's permanent or unexpired memberships at now.
	LoadActiveGroupNamesByUsername(ctx context.Context, username string, now time.Time) (groups []string, err error)
}

// NewTimedGroupMembershipProvider decorates a UserProvider with the storage backed time-limited group membership
// overlay. The overlay is additive: the groups returned by the wrapped backend (the static file database groups or
// LDAP groups) are always retained and the active overlay group names are unioned in. Consequently expiring or
// cancelling an overlay membership only removes the overlay grant; a same named group supplied by the backend keeps
// working under the original rules.
//
// The overlay deliberately performs the membership lookup on every details read rather than caching the merged set:
// a membership expiry must take effect on the next new authentication or token issuance, and membership mutations
// need no cache invalidation because the wrapped provider's cache only holds the backend groups.
func NewTimedGroupMembershipProvider(provider UserProvider, store GroupMembershipStore) UserProvider {
	return &TimedGroupMembershipProvider{
		UserProvider: provider,
		store:        store,
		now:          time.Now,
	}
}

// TimedGroupMembershipProvider is a UserProvider which unions active time-limited memberships into every group set
// it returns. All management and backend specific methods are promoted from the wrapped provider unchanged.
type TimedGroupMembershipProvider struct {
	UserProvider

	store GroupMembershipStore
	now   func() time.Time
}

// GetDetails retrieves the user's details directly from the backend and merges the active overlay memberships.
func (p *TimedGroupMembershipProvider) GetDetails(username string) (details *UserDetails, err error) {
	if details, err = p.UserProvider.GetDetails(username); err != nil {
		return nil, err
	}

	return p.withTimedGroups(details), nil
}

// GetDetailsCached retrieves the cached user details and merges the active overlay memberships. The cached value is
// cloned by the wrapped provider so merging never mutates its cache.
func (p *TimedGroupMembershipProvider) GetDetailsCached(username string) (details *UserDetails, err error) {
	if details, err = p.UserProvider.GetDetailsCached(username); err != nil {
		return nil, err
	}

	return p.withTimedGroups(details), nil
}

// GetDetailsExtended retrieves the extended user details directly from the backend and merges the active overlay
// memberships into the standard UserDetails group set consumed by authorization and OIDC claims. The extended value
// is deep cloned first so the cache owned by the wrapped provider never observes the merged group set and an expired
// overlay group cannot linger in its cache.
func (p *TimedGroupMembershipProvider) GetDetailsExtended(username string) (details *UserDetailsExtended, err error) {
	if details, err = p.UserProvider.GetDetailsExtended(username); err != nil {
		return nil, err
	}

	if details == nil {
		return nil, nil
	}

	details = cloneUserDetailsExtended(details)
	details.UserDetails = p.withTimedGroups(details.UserDetails)

	return details, nil
}

// GetDetailsExtendedCached retrieves the cached extended user details and merges the active overlay memberships.
func (p *TimedGroupMembershipProvider) GetDetailsExtendedCached(username string) (details *UserDetailsExtended, err error) {
	if details, err = p.UserProvider.GetDetailsExtendedCached(username); err != nil {
		return nil, err
	}

	if details == nil {
		return nil, nil
	}

	details = cloneUserDetailsExtended(details)
	details.UserDetails = p.withTimedGroups(details.UserDetails)

	return details, nil
}

// withTimedGroups returns a clone of details whose Groups are the union of the backend groups and the active overlay
// group names. Group comparison is case-insensitive for de-duplication while the backend spelling is preserved; the
// overlay only contributes names not already present under a case-insensitive match. A storage failure is logged and
// the backend groups are returned unchanged so the static backend behavior is never altered by an overlay lookup
// problem.
func (p *TimedGroupMembershipProvider) withTimedGroups(details *UserDetails) *UserDetails {
	if details == nil || p.store == nil {
		return details
	}

	merged := cloneUserDetails(details)

	timed, err := p.store.LoadActiveGroupNamesByUsername(context.Background(), merged.Username, p.now())
	if err != nil {
		logging.Logger().WithError(err).WithField("username", merged.Username).
			Warn("Unable to load time-limited group memberships; continuing with the authentication backend groups only")

		return merged
	}

	for _, group := range timed {
		if group == "" || slices.ContainsFunc(merged.Groups, func(existing string) bool {
			return strings.EqualFold(existing, group)
		}) {
			continue
		}

		merged.Groups = append(merged.Groups, group)
	}

	return merged
}
