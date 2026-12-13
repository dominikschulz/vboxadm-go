package argon2id

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestArgon2ID(t *testing.T) {
	pw := "foobar"
	hash, err := Generate(pw, 0)
	require.NoError(t, err)

	t.Logf("PW: %s - Hash: %s", pw, hash)
	ok, err := Validate(pw, hash)
	require.NoError(t, err)
	assert.True(t, ok)
}

func TestGenerate_DoesNotMutateDefaultParams(t *testing.T) {
	origSaltLen := DefaultParams.SaltLen

	hash, err := Generate("secret-password", 16)
	require.NoError(t, err)
	assert.Equal(t, origSaltLen, DefaultParams.SaltLen, "DefaultParams.SaltLen must not be mutated")

	ok, err := Validate("secret-password", hash)
	require.NoError(t, err)
	assert.True(t, ok)
}
