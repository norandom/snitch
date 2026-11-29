// jobs_split.go registers the jobs the desktop-split spec adds to the daemon. daemon.go is at
// the 300-line cap, so its job list grows by one call (splitJobs) and every job of this spec is
// appended here, each under its own condition. Nothing in this file decides or writes: the
// jobs read facts, and a tick that fails logs and waits for the next one.
package main

import "github.com/norandom/snitch/internal/jobs"

// splitJobs are this spec's jobs, in the order the daemon runs them.
func (d *daemon) splitJobs() []jobs.Job {
	return d.ownerJobs()
}

// ownerJobs is the owner lookup (owners.go): one tick every 10 s wherever bytes can park (the
// API's table with byte counting on, where the sweep runs), in every mode and in a bounded
// -duration run alike; the tick does nothing while nothing is parked. No owner lookup, no job.
func (d *daemon) ownerJobs() []jobs.Job {
	if d.api.owners == nil {
		return nil
	}
	return []jobs.Job{d.api.owners.job()}
}
