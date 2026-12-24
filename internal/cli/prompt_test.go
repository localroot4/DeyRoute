package cli

import (
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/localroot4/deyroute/internal/tui"
)

// An answer typed with Persian digits reads as ASCII digits.
func TestReadLinePersianDigits(t *testing.T) {
	g := &Globals{In: strings.NewReader("۴۴۳\n")}
	s, err := g.readLine()
	require.NoError(t, err)
	require.Equal(t, "443", s)
}

// The menu has no JSON output: --json without a command is a usage error,
// exit 1, never a menu drawn on stdout.
func TestMenuWithJSONIsUsageError(t *testing.T) {
	e := newEnv(t)
	out := e.fail(1, "--json")
	require.Contains(t, out, "DEY-C025")
	require.Contains(t, out, "deyroute status --json")
}

// Without any terminal (ssh without -t, cron) the menu refuses with a usage
// error that says what to do; the line menu (TERM=dumb) needs none.
func TestMenuWithoutTerminal(t *testing.T) {
	if f, err := os.Open("/dev/tty"); err == nil {
		_ = f.Close()
		t.Skip("this test process has a controlling terminal")
	}
	err := runTUIOnTerminal(tui.Options{})
	var ue *usageError
	require.ErrorAs(t, err, &ue)
	require.Contains(t, ue.Error(), "ssh -t")
}

// A group of commands under --json is a usage error, not help on stdout.
func TestGroupWithJSONIsUsageError(t *testing.T) {
	e := newEnv(t)
	out := e.fail(1, "--json", "node")
	require.Contains(t, out, "deyroute node is a group of commands")
	require.NotContains(t, e.out.String(), "Usage:")
	e = newEnv(t)
	require.Contains(t, e.ok("node"), "Usage:")
}
