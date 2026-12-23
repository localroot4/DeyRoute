package systemd

import (
	"net"
	"os"
	"strconv"
	"time"

	deyerr "github.com/localroot4/deyroute/internal/errors"
)

// sd_notify states used by the hub and node services (Type=notify units).
const (
	StateReady     = "READY=1"
	StateWatchdog  = "WATCHDOG=1"
	StateStopping  = "STOPPING=1"
	StateReloading = "RELOADING=1"
)

// notifyTimeout bounds one datagram write to the notify socket.
const notifyTimeout = time.Second

// Notify sends state (e.g. "READY=1", or several newline-separated
// assignments) to the service manager over $NOTIFY_SOCKET. It is a no-op
// returning nil when the variable is unset (not started by systemd). Path
// sockets and abstract sockets ("@name") are supported.
func Notify(state string) error {
	addr := os.Getenv("NOTIFY_SOCKET")
	if addr == "" {
		return nil
	}
	if addr[0] != '/' && addr[0] != '@' {
		return deyerr.Wrap(deyerr.X000, deyerr.Plain("unsupported NOTIFY_SOCKET address "+strconv.Quote(addr)), nil)
	}
	// On Linux the net package maps a leading '@' to the abstract namespace.
	conn, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: addr, Net: "unixgram"})
	if err != nil {
		return deyerr.Wrap(deyerr.X000, err, nil)
	}
	defer func() { _ = conn.Close() }()
	if err := conn.SetWriteDeadline(time.Now().Add(notifyTimeout)); err != nil {
		return deyerr.Wrap(deyerr.X000, err, nil)
	}
	if _, err := conn.Write([]byte(state)); err != nil {
		return deyerr.Wrap(deyerr.X000, err, nil)
	}
	return nil
}
