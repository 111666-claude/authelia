// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package session

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseDeviceInfo(t *testing.T) {
	testCases := []struct {
		name      string
		userAgent string
		expected  DeviceInfo
	}{
		{
			"ShouldParseChromeOnWindowsDesktop",
			"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
			DeviceInfo{Browser: "Chrome", OperatingSystem: "Windows", Platform: DevicePlatformDesktop},
		},
		{
			"ShouldParseFirefoxOnMacOS",
			"Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:133.0) Gecko/20100101 Firefox/133.0",
			DeviceInfo{Browser: "Firefox", OperatingSystem: "macOS", Platform: DevicePlatformDesktop},
		},
		{
			"ShouldParseSafariOnIPhone",
			"Mozilla/5.0 (iPhone; CPU iPhone OS 18_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.2 Mobile/15E148 Safari/604.1",
			DeviceInfo{Browser: "Safari", OperatingSystem: "iOS", Platform: DevicePlatformMobile},
		},
		{
			"ShouldParseChromeOnAndroidPhone",
			"Mozilla/5.0 (Linux; Android 15; Pixel 9) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36",
			DeviceInfo{Browser: "Chrome", OperatingSystem: "Android", Platform: DevicePlatformMobile},
		},
		{
			"ShouldParseChromeOnAndroidTablet",
			"Mozilla/5.0 (Linux; Android 15; Pixel Tablet) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
			DeviceInfo{Browser: "Chrome", OperatingSystem: "Android", Platform: DevicePlatformTablet},
		},
		{
			"ShouldParseIPadAsTablet",
			"Mozilla/5.0 (iPad; CPU OS 18_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.2 Mobile/15E148 Safari/604.1",
			DeviceInfo{Browser: "Safari", OperatingSystem: "iOS", Platform: DevicePlatformTablet},
		},
		{
			"ShouldParseIPadOSDesktopModeAsTablet",
			"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.2 Safari/605.1.15 Touch",
			DeviceInfo{Browser: "Safari", OperatingSystem: "iOS", Platform: DevicePlatformTablet},
		},
		{
			"ShouldParseEdgeOnWindows",
			"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0",
			DeviceInfo{Browser: "Edge", OperatingSystem: "Windows", Platform: DevicePlatformDesktop},
		},
		{
			"ShouldParseFirefoxOnUbuntu",
			"Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0",
			DeviceInfo{Browser: "Firefox", OperatingSystem: "Linux", Platform: DevicePlatformDesktop},
		},
		{
			"ShouldReportUnknownsForAnEmptyHeader",
			"",
			DeviceInfo{Browser: UnknownDevice, OperatingSystem: UnknownDevice, Platform: DevicePlatformDesktop},
		},
		{
			"ShouldReportUnknownsForAnUnrecognizedAgent",
			"SomeCustomAgent/1.0",
			DeviceInfo{Browser: UnknownDevice, OperatingSystem: UnknownDevice, Platform: DevicePlatformDesktop},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			actual := ParseDeviceInfo(tc.userAgent)

			assert.Equal(t, tc.expected.Browser, actual.Browser)
			assert.Equal(t, tc.expected.OperatingSystem, actual.OperatingSystem)
			assert.Equal(t, tc.expected.Platform, actual.Platform)
			assert.Equal(t, tc.userAgent, actual.UserAgent)
		})
	}
}

func TestParseDeviceInfoShouldTruncateAnOversizedUserAgent(t *testing.T) {
	userAgent := strings.Repeat("a", DeviceUserAgentMaxLength*2)

	device := ParseDeviceInfo(userAgent)

	assert.Len(t, device.UserAgent, DeviceUserAgentMaxLength)
	assert.Equal(t, strings.Repeat("a", DeviceUserAgentMaxLength), device.UserAgent)
}

func TestDeviceInfoShouldRoundTripMessagePack(t *testing.T) {
	device := DeviceInfo{
		Browser:         "Chrome",
		OperatingSystem: "Windows",
		Platform:        DevicePlatformDesktop,
		UserAgent:       "Mozilla/5.0 Chrome/131",
	}

	data, err := device.MarshalMsg(nil)
	require.NoError(t, err)
	assert.NotEmpty(t, data)

	var decoded DeviceInfo

	remaining, err := decoded.UnmarshalMsg(data)
	require.NoError(t, err)
	assert.Empty(t, remaining)
	assert.Equal(t, device, decoded)
}

func TestUserSessionShouldRoundTripDeviceAndCreationTime(t *testing.T) {
	userSession := NewUserSession(testUsername)
	userSession.CreatedAt = 1700000000
	userSession.Device = &DeviceInfo{
		Browser:         "Safari",
		OperatingSystem: "iOS",
		Platform:        DevicePlatformMobile,
		UserAgent:       "iPhone",
	}

	data, err := userSession.MarshalMsg(nil)
	require.NoError(t, err)

	var decoded UserSession

	remaining, err := decoded.UnmarshalMsg(data)
	require.NoError(t, err)
	assert.Empty(t, remaining)
	require.NotNil(t, decoded.Device)
	assert.Equal(t, int64(1700000000), decoded.CreatedAt)
	assert.Equal(t, *userSession.Device, *decoded.Device)
}
