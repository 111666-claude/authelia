// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package commands

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/authelia/authelia/v4/internal/model"
	"github.com/authelia/authelia/v4/internal/storage"
	"github.com/authelia/authelia/v4/internal/utils"
)

// membershipCLIResponse is the table/JSON representation of a membership row for the CLI.
type membershipCLIResponse struct {
	Username  string     `json:"username"`
	Group     string     `json:"group"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	Version   int        `json:"version"`
	Active    bool       `json:"active"`
}

func newUsersMembershipsCmd(ctx *CmdCtx) (cmd *cobra.Command) {
	cmd = &cobra.Command{
		Use:               "memberships",
		Short:             cmdAutheliaUsersMembershipsShort,
		Long:              cmdAutheliaUsersMembershipsLong,
		Example:           cmdAutheliaUsersMembershipsExample,
		Args:              cobra.NoArgs,
		RunE:              usersParentRunE,
		DisableAutoGenTag: true,
	}

	cmd.AddCommand(
		newUsersMembershipsListCmd(ctx),
		newUsersMembershipsGrantCmd(ctx),
		newUsersMembershipsRenewCmd(ctx),
		newUsersMembershipsRevokeCmd(ctx),
	)

	return cmd
}

func newUsersMembershipsListCmd(ctx *CmdCtx) (cmd *cobra.Command) {
	cmd = &cobra.Command{
		Use:               "list <username>",
		Short:             cmdAutheliaUsersMembershipsListShort,
		Long:              cmdAutheliaUsersMembershipsListLong,
		Example:           cmdAutheliaUsersMembershipsListExample,
		Args:              cobra.ExactArgs(1),
		PreRunE:           ctx.usersStoragePreRunE(),
		RunE:              ctx.UsersMembershipsListRunE(),
		DisableAutoGenTag: true,
	}

	cmd.Flags().String(cmdFlagNameFormat, cmdFlagValueFormatTable, "output format, options are 'table' or 'json'")

	return cmd
}

func newUsersMembershipsGrantCmd(ctx *CmdCtx) (cmd *cobra.Command) {
	cmd = &cobra.Command{
		Use:               "grant <username> <group>",
		Short:             cmdAutheliaUsersMembershipsGrantShort,
		Long:              cmdAutheliaUsersMembershipsGrantLong,
		Example:           cmdAutheliaUsersMembershipsGrantExample,
		Args:              cobra.ExactArgs(2),
		PreRunE:           ctx.usersStoragePreRunE(),
		RunE:              ctx.UsersMembershipsGrantRunE(),
		DisableAutoGenTag: true,
	}

	cmd.Flags().String(cmdFlagNameExpiresAt, "", "optional expiry as an RFC 3339 timestamp or a Go duration such as 168h")

	return cmd
}

func newUsersMembershipsRenewCmd(ctx *CmdCtx) (cmd *cobra.Command) {
	cmd = &cobra.Command{
		Use:               "renew <username> <group>",
		Short:             cmdAutheliaUsersMembershipsRenewShort,
		Long:              cmdAutheliaUsersMembershipsRenewLong,
		Example:           cmdAutheliaUsersMembershipsRenewExample,
		Args:              cobra.ExactArgs(2),
		PreRunE:           ctx.usersStoragePreRunE(),
		RunE:              ctx.UsersMembershipsRenewRunE(),
		DisableAutoGenTag: true,
	}

	cmd.Flags().Int(cmdFlagNameVersion, 0, "the current membership version observed before renewal")
	cmd.Flags().String(cmdFlagNameExpiresAt, "", "new expiry as an RFC 3339 timestamp or a Go duration such as 168h; defaults to the current expiry")

	_ = cmd.MarkFlagRequired(cmdFlagNameVersion)

	return cmd
}

func newUsersMembershipsRevokeCmd(ctx *CmdCtx) (cmd *cobra.Command) {
	cmd = &cobra.Command{
		Use:               "revoke <username> <group>",
		Short:             cmdAutheliaUsersMembershipsRevokeShort,
		Long:              cmdAutheliaUsersMembershipsRevokeLong,
		Example:           cmdAutheliaUsersMembershipsRevokeExample,
		Args:              cobra.ExactArgs(2),
		PreRunE:           ctx.usersStoragePreRunE(),
		RunE:              ctx.UsersMembershipsRevokeRunE(),
		DisableAutoGenTag: true,
	}

	return cmd
}

// UsersMembershipsListRunE prints the administrator managed memberships of a user.
func (ctx *CmdCtx) UsersMembershipsListRunE() func(cmd *cobra.Command, args []string) (err error) {
	return func(cmd *cobra.Command, args []string) (err error) {
		defer func() {
			err = ctx.usersCloseProviders(err)
		}()

		username := args[0]

		var format string

		if format, err = usersFormatFlag(cmd); err != nil {
			return err
		}

		if _, err = ctx.providers.UserProvider.GetUser(username); err != nil {
			return fmt.Errorf("error retrieving user '%s' from the authentication backend: %w", username, err)
		}

		memberships, err := ctx.providers.StorageProvider.LoadUserGroupMembershipsByUsername(ctx, username)
		if err != nil {
			return fmt.Errorf("error retrieving group memberships for user '%s': %w", username, err)
		}

		now := time.Now().UTC()

		rows := make([]membershipCLIResponse, 0, len(memberships))

		for _, membership := range memberships {
			rows = append(rows, membershipCLIResponse{
				Username:  membership.Username,
				Group:     membership.GroupName,
				ExpiresAt: membership.ExpiresAt,
				Version:   membership.Version,
				Active:    membership.Active(now),
			})
		}

		switch format {
		case cmdFlagValueFormatJSON:
			encoder := json.NewEncoder(cmd.OutOrStdout())
			encoder.SetIndent("", "  ")
			encoder.SetEscapeHTML(false)

			return encoder.Encode(rows)
		default:
			tableRows := make([][]string, 0, len(rows))

			for _, row := range rows {
				expires := "permanent"

				if row.ExpiresAt != nil {
					expires = row.ExpiresAt.Format(time.RFC3339)
				}

				tableRows = append(tableRows, []string{
					row.Username,
					row.Group,
					expires,
					fmt.Sprintf("%d", row.Version),
					fmt.Sprintf("%t", row.Active),
				})
			}

			return utils.RenderTable(cmd.OutOrStdout(), []string{"User", "Group", "Expires At", "Version", "Active"}, tableRows)
		}
	}
}

// UsersMembershipsGrantRunE creates a new membership with version 1.
func (ctx *CmdCtx) UsersMembershipsGrantRunE() func(cmd *cobra.Command, args []string) (err error) {
	return func(cmd *cobra.Command, args []string) (err error) {
		defer func() {
			err = ctx.usersCloseProviders(err)
		}()

		username, group := args[0], args[1]

		if !utils.ValidateNewGroup(group) {
			return fmt.Errorf("group name '%s' is invalid: the group name must be 1 to 100 characters of letters, numbers, periods, hyphens and underscores, and may contain spaces only between other characters", group)
		}

		if _, err = ctx.providers.UserProvider.GetUser(username); err != nil {
			return fmt.Errorf("error retrieving user '%s' from the authentication backend: %w", username, err)
		}

		var expiresAt *time.Time

		if expiresAt, err = parseMembershipExpiryFlag(cmd); err != nil {
			return err
		}

		created, err := ctx.providers.StorageProvider.CreateUserGroupMembership(ctx, model.UserGroupMembership{
			Username:  username,
			GroupName: group,
			ExpiresAt: expiresAt,
		})
		if err != nil {
			if errors.Is(err, storage.ErrGroupMembershipAlreadyExists) {
				return fmt.Errorf("membership of user '%s' in group '%s' already exists; renew it with its current version", username, group)
			}

			return fmt.Errorf("error granting group membership for user '%s' and group '%s': %w", username, group, err)
		}

		expiry := "permanent"

		if created.ExpiresAt != nil {
			expiry = created.ExpiresAt.Format(time.RFC3339)
		}

		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Successfully granted user '%s' membership in group '%s' (version %d, expires %s).\n",
			username, group, created.Version, expiry)

		return nil
	}
}

// UsersMembershipsRenewRunE conditionally renews a membership using the required version flag.
func (ctx *CmdCtx) UsersMembershipsRenewRunE() func(cmd *cobra.Command, args []string) (err error) {
	return func(cmd *cobra.Command, args []string) (err error) {
		defer func() {
			err = ctx.usersCloseProviders(err)
		}()

		username, group := args[0], args[1]

		version, err := cmd.Flags().GetInt(cmdFlagNameVersion)
		if err != nil {
			return err
		}

		if version < 1 {
			return fmt.Errorf("flag '--%s' is required and must be a positive integer", cmdFlagNameVersion)
		}

		existing, err := ctx.providers.StorageProvider.LoadUserGroupMembership(ctx, username, group)
		if err != nil {
			return fmt.Errorf("error retrieving group membership for user '%s' and group '%s': %w", username, group, err)
		}

		var expiresAt *time.Time

		if cmd.Flags().Changed(cmdFlagNameExpiresAt) {
			if expiresAt, err = parseMembershipExpiryFlag(cmd); err != nil {
				return err
			}
		} else {
			expiresAt = existing.ExpiresAt
		}

		updated, err := ctx.providers.StorageProvider.RenewUserGroupMembership(ctx, username, group, version, expiresAt, time.Now().UTC())
		if err != nil {
			switch {
			case errors.Is(err, storage.ErrGroupMembershipVersionConflict):
				// Reload so the hint reports the version actually persisted after the winning concurrent renewal,
				// rather than the version observed before this request.
				current := existing.Version
				if latest, loadErr := ctx.providers.StorageProvider.LoadUserGroupMembership(ctx, username, group); loadErr == nil && latest != nil {
					current = latest.Version
				}

				return fmt.Errorf("version conflict renewing membership of user '%s' in group '%s': the current version is %d; reload the membership and retry with --version %d",
					username, group, current, current)
			case errors.Is(err, storage.ErrGroupMembershipNotFound):
				return fmt.Errorf("membership of user '%s' in group '%s' was deleted before the renewal", username, group)
			default:
				return fmt.Errorf("error renewing group membership for user '%s' and group '%s': %w", username, group, err)
			}
		}

		expiry := "permanent"

		if updated.ExpiresAt != nil {
			expiry = updated.ExpiresAt.Format(time.RFC3339)
		}

		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Successfully renewed user '%s' membership in group '%s' (new version %d, expires %s).\n",
			username, group, updated.Version, expiry)

		return nil
	}
}

// UsersMembershipsRevokeRunE removes the overlay membership row.
func (ctx *CmdCtx) UsersMembershipsRevokeRunE() func(cmd *cobra.Command, args []string) (err error) {
	return func(cmd *cobra.Command, args []string) (err error) {
		defer func() {
			err = ctx.usersCloseProviders(err)
		}()

		username, group := args[0], args[1]

		if err = ctx.providers.StorageProvider.DeleteUserGroupMembership(ctx, username, group); err != nil {
			if errors.Is(err, storage.ErrGroupMembershipNotFound) {
				return fmt.Errorf("membership of user '%s' in group '%s' does not exist", username, group)
			}

			return fmt.Errorf("error revoking group membership for user '%s' and group '%s': %w", username, group, err)
		}

		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Successfully revoked user '%s' membership in group '%s'.\n", username, group)

		return nil
	}
}

// parseMembershipExpiryFlag parses the --expires-at value as either a Go duration (relative to now) or an RFC 3339
// timestamp. A blank value means no expiry.
func parseMembershipExpiryFlag(cmd *cobra.Command) (expiresAt *time.Time, err error) {
	raw, err := cmd.Flags().GetString(cmdFlagNameExpiresAt)
	if err != nil {
		return nil, err
	}

	raw = strings.TrimSpace(raw)

	if raw == "" {
		return nil, nil
	}

	if duration, parseErr := time.ParseDuration(raw); parseErr == nil {
		if duration <= 0 {
			return nil, fmt.Errorf("flag '--%s' duration must be positive", cmdFlagNameExpiresAt)
		}

		value := time.Now().UTC().Add(duration)

		return &value, nil
	}

	parsed, parseErr := time.Parse(time.RFC3339Nano, raw)
	if parseErr != nil {
		return nil, fmt.Errorf("flag '--%s' value '%s' must be an RFC 3339 timestamp or a Go duration such as 168h", cmdFlagNameExpiresAt, raw)
	}

	parsed = parsed.UTC()

	if !parsed.After(time.Now().UTC()) {
		return nil, fmt.Errorf("flag '--%s' timestamp must be in the future", cmdFlagNameExpiresAt)
	}

	return &parsed, nil
}
