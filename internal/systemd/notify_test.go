package systemd

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.uber.org/goleak"
)

func TestMain(m *testing.M) { goleak.VerifyTestMain(m) }

func listen(t *testing.T, addr string) *net.UnixConn {
	t.Helper()
	conn, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: addr, Net: "unixgram"})
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func recv(t *testing.T, conn *net.UnixConn) string {
	t.Helper()
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(2*time.Second)))
	buf := make([]byte, 4096)
	n, _, err := conn.ReadFromUnix(buf)
	require.NoError(t, err)
	return string(buf[:n])
}

func TestNotifyUnset(t *testing.T) {
	t.Setenv("NOTIFY_SOCKET", "")
	require.NoError(t, Notify(StateReady))
}

func TestNotifyPathSocket(t *testing.T) {
	dir, err := os.MkdirTemp("", "dn") // short path: sun_path is 108 bytes
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	addr := filepath.Join(dir, "notify.sock")
	conn := listen(t, addr)
	t.Setenv("NOTIFY_SOCKET", addr)

	require.NoError(t, Notify(StateReady))
	require.Equal(t, "READY=1", recv(t, conn))
	require.NoError(t, Notify("STATUS=3 tunnels up"))
	require.Equal(t, "STATUS=3 tunnels up", recv(t, conn))
	require.NoError(t, Notify(StateStopping+"\nSTATUS=bye"))
	require.Equal(t, "STOPPING=1\nSTATUS=bye", recv(t, conn))
}

func TestNotifyAbstractSocket(t *testing.T) {
	addr := fmt.Sprintf("@deyroute-test-%d-%d", os.Getpid(), time.Now().UnixNano())
	conn := listen(t, addr)
	t.Setenv("NOTIFY_SOCKET", addr)
	require.NoError(t, Notify(StateWatchdog))
	require.Equal(t, "WATCHDOG=1", recv(t, conn))
}

func TestNotifyErrors(t *testing.T) {
	t.Setenv("NOTIFY_SOCKET", "vsock:2:1234")
	require.Error(t, Notify(StateReady))
	t.Setenv("NOTIFY_SOCKET", filepath.Join(t.TempDir(), "missing.sock"))
	require.Error(t, Notify(StateReady))
}
