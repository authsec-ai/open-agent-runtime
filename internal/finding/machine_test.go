package finding

import "testing"

// The console knows a connected machine by this id: a change here makes every
// one of them appear as a new machine.
func TestMachineIDIsStable(t *testing.T) {
	if got := machineID("os-id", "workspace"); got != "ad685601e0efe8b5ade46bd6da59ad45" {
		t.Errorf("machine id changed: %s", got)
	}
}
