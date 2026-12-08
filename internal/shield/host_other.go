//go:build !linux

package shield

// readHost is only available on Linux.
func readHost() (hostCounters, bool) { return hostCounters{}, false }
