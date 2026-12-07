// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package commands

import (
	"testing"
	"time"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseMembershipExpiryFlag(t *testing.T) {
	t.Run("EmptyMeansPermanent", func(t *testing.T) {
		cmd := newUsersMembershipsGrantCmd(NewCmdCtx())

		require.NoError(t, cmd.Flags().Set(cmdFlagNameExpiresAt, ""))

		expiresAt, err := parseMembershipExpiryFlag(cmd)
		require.NoError(t, err)
		assert.Nil(t, expiresAt)
	})

	t.Run("DurationIsRelative", func(t *testing.T) {
		cmd := newUsersMembershipsGrantCmd(NewCmdCtx())

		before := time.Now().UTC()
		require.NoError(t, cmd.Flags().Set(cmdFlagNameExpiresAt, "168h"))

		expiresAt, err := parseMembershipExpiryFlag(cmd)
		require.NoError(t, err)
		require.NotNil(t, expiresAt)

		after := time.Now().UTC()
		assert.WithinDuration(t, before.Add(168*time.Hour), *expiresAt, 5*time.Second)
		assert.True(t, expiresAt.After(after))
	})

	t.Run("NonPositiveDurationRejected", func(t *testing.T) {
		cmd := newUsersMembershipsGrantCmd(NewCmdCtx())

		require.NoError(t, cmd.Flags().Set(cmdFlagNameExpiresAt, "0s"))

		_, err := parseMembershipExpiryFlag(cmd)
		require.Error(t, err)
	})

	t.Run("RFC3339FutureAccepted", func(t *testing.T) {
		cmd := newUsersMembershipsGrantCmd(NewCmdCtx())

		future := time.Now().UTC().Add(2 * time.Hour).Format(time.RFC3339)
		require.NoError(t, cmd.Flags().Set(cmdFlagNameExpiresAt, future))

		expiresAt, err := parseMembershipExpiryFlag(cmd)
		require.NoError(t, err)
		require.NotNil(t, expiresAt)
		assert.Equal(t, future, expiresAt.Format(time.RFC3339))
	})

	t.Run("PastTimestampRejected", func(t *testing.T) {
		cmd := newUsersMembershipsGrantCmd(NewCmdCtx())

		require.NoError(t, cmd.Flags().Set(cmdFlagNameExpiresAt, "2001-01-01T00:00:00Z"))

		_, err := parseMembershipExpiryFlag(cmd)
		require.Error(t, err)
	})

	t.Run("GarbageRejected", func(t *testing.T) {
		cmd := newUsersMembershipsGrantCmd(NewCmdCtx())

		require.NoError(t, cmd.Flags().Set(cmdFlagNameExpiresAt, "not-a-time"))

		_, err := parseMembershipExpiryFlag(cmd)
		require.Error(t, err)
	})
}

func TestUsersMembershipsCommandTree(t *testing.T) {
	root := newUsersMembershipsCmd(NewCmdCtx())

	assert.Equal(t, "memberships", root.Name())

	subcommands := map[string]bool{}

	for _, cmd := range root.Commands() {
		subcommands[cmd.Name()] = true
	}

	assert.True(t, subcommands["list"], "expected list subcommand")
	assert.True(t, subcommands["grant"], "expected grant subcommand")
	assert.True(t, subcommands["renew"], "expected renew subcommand")
	assert.True(t, subcommands["revoke"], "expected revoke subcommand")

	renew := findMembershipSubcommand(t, root, "renew")
	versionFlag := renew.Flags().Lookup(cmdFlagNameVersion)
	require.NotNil(t, versionFlag)
	assert.Equal(t, "int", versionFlag.Value.Type())

	grant := findMembershipSubcommand(t, root, "grant")
	expiryFlag := grant.Flags().Lookup(cmdFlagNameExpiresAt)
	require.NotNil(t, expiryFlag)
}

func findMembershipSubcommand(t *testing.T, parent *cobra.Command, name string) *cobra.Command {
	t.Helper()

	for _, cmd := range parent.Commands() {
		if cmd.Name() == name {
			return cmd
		}
	}

	require.FailNow(t, "subcommand not found", name)

	return nil
}
