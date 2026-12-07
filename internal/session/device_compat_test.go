// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package session

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/tinylib/msgp/msgp"
)

func TestUserSessionShouldDecodeALegacyRecordWithoutTheDeviceFields(t *testing.T) {
	// A map which only carries the keys a session had before device capture was added.
	fields := map[string]func([]byte) []byte{
		"d":   func(b []byte) []byte { return msgp.AppendString(b, testDomain) },
		"p":   func(b []byte) []byte { return msgp.AppendString(b, "legacy-public-id") },
		"u":   func(b []byte) []byte { return msgp.AppendString(b, testUsername) },
		"act": func(b []byte) []byte { return msgp.AppendInt64(b, 1700000000) },
		"amr": func(b []byte) []byte { return msgp.AppendMapHeader(b, 0) },
	}

	buf := msgp.AppendMapHeader(nil, uint32(len(fields)))

	for key, appendValue := range fields {
		buf = msgp.AppendString(buf, key)
		buf = appendValue(buf)
	}

	var decoded UserSession

	remaining, err := decoded.UnmarshalMsg(buf)
	require.NoError(t, err)
	assert.Empty(t, remaining)

	assert.Equal(t, testUsername, decoded.Username)
	assert.Equal(t, "legacy-public-id", decoded.PublicID)
	assert.Zero(t, decoded.CreatedAt)
	assert.Nil(t, decoded.Device)
}
