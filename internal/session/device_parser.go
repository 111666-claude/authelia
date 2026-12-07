// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package session

import "strings"

// ParseDeviceInfo derives an owner readable DeviceInfo from a User-Agent header. It performs a best effort match of
// the common browser, operating system, and device class tokens without any external dependency, and retains the raw
// header truncated to DeviceUserAgentMaxLength. An empty header yields a DeviceInfo which reports every derived
// attribute as UnknownDevice.
func ParseDeviceInfo(userAgent string) (device DeviceInfo) {
	device = DeviceInfo{
		Browser:         UnknownDevice,
		OperatingSystem: UnknownDevice,
		Platform:        DevicePlatformDesktop,
		UserAgent:       truncateUserAgent(userAgent),
	}

	ua := userAgent

	if p, ok := detectPlatform(ua); ok {
		device.Platform = p
	}

	if os, ok := detectOperatingSystem(ua); ok {
		device.OperatingSystem = os
	}

	if browser, ok := detectBrowser(ua); ok {
		device.Browser = browser
	}

	return device
}

func truncateUserAgent(userAgent string) string {
	if len(userAgent) <= DeviceUserAgentMaxLength {
		return userAgent
	}

	return userAgent[:DeviceUserAgentMaxLength]
}

// detectPlatform distinguishes phones and tablets from desktop user agents. The iPadOS desktop mode tokens are matched
// before the generic desktop fallback.
func detectPlatform(ua string) (platform string, ok bool) {
	lower := strings.ToLower(ua)

	switch {
	case strings.Contains(lower, "ipad"):
		return DevicePlatformTablet, true
	case strings.Contains(lower, "tablet") || strings.Contains(lower, "kindle") || strings.Contains(lower, "silk") || strings.Contains(lower, "playbook"):
		return DevicePlatformTablet, true
	case strings.Contains(lower, "mobile") || strings.Contains(lower, "iphone") || strings.Contains(lower, "android"):
		return DevicePlatformMobile, true
	}

	// iPadOS 13+ presents itself as macOS desktop Safari; the Macintosh token paired with a touch capability is the only
	// signal Apple leaves. A regular macOS user agent has no Touch token.
	if strings.Contains(lower, "macintosh") && strings.Contains(lower, "touch") {
		return DevicePlatformTablet, true
	}

	return DevicePlatformDesktop, false
}

// detectOperatingSystem matches the operating system tokens in the order that disambiguates the overlapping ones, such
// as Android devices which also carry a Linux token and iOS devices which carry a Macintosh token.
func detectOperatingSystem(ua string) (os string, ok bool) {
	lower := strings.ToLower(ua)

	switch {
	case strings.Contains(lower, "iphone") || strings.Contains(lower, "ipad") || (strings.Contains(lower, "macintosh") && strings.Contains(lower, "touch")):
		return "iOS", true
	case strings.Contains(lower, "android"):
		return "Android", true
	case strings.Contains(lower, "windows"):
		return "Windows", true
	case strings.Contains(lower, "macintosh") || strings.Contains(lower, "mac os x"):
		return "macOS", true
	case strings.Contains(lower, "cros"):
		return "ChromeOS", true
	case strings.Contains(lower, "fuchsia"):
		return "Fuchsia", true
	case strings.Contains(lower, "linux"):
		return "Linux", true
	case strings.Contains(lower, "ios"):
		return "iOS", true
	}

	return UnknownDevice, false
}

// detectBrowser matches the user agent itself rather than its rendering engine. Chromium based browsers all carry a
// Chrome token, so the specific browsers are matched first and Chrome itself last.
func detectBrowser(ua string) (browser string, ok bool) {
	lower := strings.ToLower(ua)

	switch {
	case strings.Contains(lower, "edg/") || strings.Contains(lower, "edgios/") || strings.Contains(lower, "edge/"):
		return "Edge", true
	case strings.Contains(lower, "opr/") || strings.Contains(lower, "opera") || strings.Contains(lower, "opios/"):
		return "Opera", true
	case strings.Contains(lower, "samsungbrowser/"):
		return "Samsung Internet", true
	case strings.Contains(lower, "vivaldi"):
		return "Vivaldi", true
	case strings.Contains(lower, "brave"):
		return "Brave", true
	case strings.Contains(lower, "duckduckgo/"):
		return "DuckDuckGo", true
	case strings.Contains(lower, "firefox/") || strings.Contains(lower, "fxios/"):
		return "Firefox", true
	case strings.Contains(lower, "chrome/") || strings.Contains(lower, "crios/"):
		return "Chrome", true
	case strings.Contains(lower, "safari/") && strings.Contains(lower, "version/"):
		return "Safari", true
	case strings.Contains(lower, "msie") || strings.Contains(lower, "trident/"):
		return "Internet Explorer", true
	}

	return UnknownDevice, false
}
