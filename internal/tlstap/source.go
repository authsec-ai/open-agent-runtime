package tlstap

// Source is a running TLS tap (Start).
type Source interface {
	// Events are the model requests and tool calls seen.
	Events() <-chan Event
	// Targets names the processes to probe: the agents' processes now. A
	// process left out is no longer probed.
	Targets(pids []int)
	Close()
}
