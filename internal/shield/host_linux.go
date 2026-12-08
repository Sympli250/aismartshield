package shield

import (
	"os"
	"strconv"
	"strings"
)

// readHost reads the counters of the machine from /proc. In a container
// they describe the host, not the container.
func readHost() (h hostCounters, ok bool) {
	stat, err := os.ReadFile("/proc/stat")
	if err != nil {
		return h, false
	}
	line, _, _ := strings.Cut(string(stat), "\n")
	f := strings.Fields(line)
	if len(f) < 6 || f[0] != "cpu" {
		return h, false
	}
	for i, v := range f[1:] {
		n, _ := strconv.ParseFloat(v, 64)
		h.cpuTotal += n
		if i == 3 || i == 4 { // idle, iowait
			h.cpuIdle += n
		}
	}
	mem, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return h, false
	}
	for _, l := range strings.Split(string(mem), "\n") {
		f := strings.Fields(l)
		if len(f) < 2 {
			continue
		}
		n, _ := strconv.ParseFloat(f[1], 64)
		switch f[0] {
		case "MemTotal:":
			h.memTotalKB = n
		case "MemAvailable:":
			h.memAvailKB = n
		}
	}
	if load, err := os.ReadFile("/proc/loadavg"); err == nil {
		if f := strings.Fields(string(load)); len(f) > 0 {
			h.load1, _ = strconv.ParseFloat(f[0], 64)
		}
	}
	return h, h.cpuTotal > 0 && h.memTotalKB > 0
}
