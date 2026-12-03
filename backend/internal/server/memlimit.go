package server

import (
	"log/slog"
	"math"
	"os"
	"runtime/debug"
	"strconv"
	"strings"
)

// memoryLimitShare is the part of the container's memory limit Go's garbage collector aims to stay under.
// Every password check allocates 64 MiB that is garbage at once; without a limit Go lets that garbage pile
// up past the container's limit and the pod is OOM-killed (measured: 8 sign-ins at once reached 614 MB
// against a 512 MiB limit). The rest is room for what the collector cannot reclaim in time.
const memoryLimitShare = 0.75

// cgroupMemoryFiles are where the container's memory limit can be read: cgroup v2, then v1.
var cgroupMemoryFiles = []string{"/sys/fs/cgroup/memory.max", "/sys/fs/cgroup/memory/memory.limit_in_bytes"}

// SetMemoryLimit gives Go a soft memory limit of memoryLimitShare of the container's limit, unless
// GOMEMLIMIT is set (then Go already uses it) or no limit is found (outside a container). It returns the
// limit set, or 0.
func SetMemoryLimit() int64 {
	if os.Getenv("GOMEMLIMIT") != "" {
		return 0
	}
	for _, f := range cgroupMemoryFiles {
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		limit, ok := parseCgroupLimit(string(b))
		if !ok {
			return 0
		}
		soft := int64(float64(limit) * memoryLimitShare)
		debug.SetMemoryLimit(soft)
		slog.Debug("memory limit set from the container's", "container_bytes", limit, "go_bytes", soft)
		return soft
	}
	return 0
}

// parseCgroupLimit reads a cgroup memory limit: a number of bytes, or "max" (v2) or a huge number (v1)
// for no limit.
func parseCgroupLimit(s string) (int64, bool) {
	s = strings.TrimSpace(s)
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n <= 0 || n >= math.MaxInt64/2 {
		return 0, false
	}
	return n, true
}
