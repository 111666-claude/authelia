// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package session

const (
	// DevicePlatformMobile is the Platform value for sessions established from a phone.
	DevicePlatformMobile = "mobile"

	// DevicePlatformTablet is the Platform value for sessions established from a tablet.
	DevicePlatformTablet = "tablet"

	// DevicePlatformDesktop is the Platform value for sessions established from a desktop or laptop computer.
	DevicePlatformDesktop = "desktop"

	// UnknownDevice is reported when a device attribute can't be derived from the User-Agent header.
	UnknownDevice = "Unknown"

	// DeviceUserAgentMaxLength is the longest raw User-Agent retained on a session. The value is only ever displayed
	// back to the session owner and is capped so an oversized header can't bloat the session record.
	DeviceUserAgentMaxLength = 512
)
