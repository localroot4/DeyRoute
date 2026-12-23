package cli

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// An answer typed with Persian digits reads as ASCII digits.
func TestReadLinePersianDigits(t *testing.T) {
	g := &Globals{In: strings.NewReader("۴۴۳\n")}
	s, err := g.readLine()
	require.NoError(t, err)
	require.Equal(t, "443", s)
}
