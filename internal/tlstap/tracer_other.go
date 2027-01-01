//go:build !linux

package tlstap

import (
	"errors"

	"github.com/authsec-ai/open-agent-runtime/internal/sensor"
)

// Start reports that the TLS tap exists only on Linux.
func Start(sensor.Sensor) (Source, error) {
	return nil, errors.New("reading tool calls is Linux only")
}
