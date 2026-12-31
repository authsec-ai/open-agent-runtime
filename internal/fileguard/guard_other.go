//go:build !linux

package fileguard

// Guard is only available on Linux.
type Guard struct{}

func Open() (*Guard, error)                                           { return nil, ErrUnavailable }
func (*Guard) Close() error                                           { return nil }
func (*Guard) Refusals() <-chan Refusal                               { return nil }
func (*Guard) Identify([]string) (map[string]Ident, map[string]error) { return nil, nil }
func (*Guard) SetRules(uint32, map[Key]Rule) error                    { return ErrUnavailable }
func (*Guard) DropRules(uint32)                                       {}
func (*Guard) SetAgent(uint64, uint32, Mode, bool) error              { return ErrUnavailable }
func (*Guard) RemoveAgent(uint64)                                     {}
