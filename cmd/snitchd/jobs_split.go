// jobs_split.go registers the jobs the desktop-split spec adds to the daemon. daemon.go is at
// the 300-line cap, so its job list grows by one call (splitJobs) and every job of this spec is
// appended here, each under its own condition. The temporary store is active even when the API is off.
package main

import "github.com/norandom/snitch/internal/jobs"

// splitJobs are this spec's jobs, in the order the daemon runs them.
func (d *daemon) splitJobs(r *reloader) []jobs.Job {
	d.temp.clock = r.clock
	r.fallback = d.fallbackTemporary
	js := append(d.ownerJobs(), d.tunnelJobs()...)
	return append(js, jobs.Every(filePollPeriod, d.temporaryTick(r)))
}

// tunnelJobs is the tunnel classification's job (tunnelscan.go): wherever the API runs, since
// the class is a fact of the API's events and rows; it starts the scans and interface reads off
// the event pump. No API, no classification, no job.
func (d *daemon) tunnelJobs() []jobs.Job {
	if d.api.tunnel == nil {
		return nil
	}
	return []jobs.Job{d.api.tunnel.job()}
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
