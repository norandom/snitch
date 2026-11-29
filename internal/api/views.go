// views.go: the reply's read-only view types, the payload shapes of the rules, programs,
// learned and status replies: the rules summary, one rule, one declared program, one learned
// observation and the DNS tap's status. They are projections the daemon fills from memory;
// nothing here decides or writes anything.

package api

// RulesSummary is the startup line's numbers plus the files they came from.
type RulesSummary struct {
	Programs    int    `json:"programs"`
	Resolved    int    `json:"resolved"`
	Executables int    `json:"executables"`
	Rules       int    `json:"rules"`
	File        string `json:"file"`
	Overlay     string `json:"overlay"`
}

// RuleView is one rule as the rules reply lists it.
type RuleView struct {
	Id       int    `json:"id"`
	Program  string `json:"program"`
	To       string `json:"to"`
	Protocol string `json:"protocol"`
	Port     int    `json:"port"`
	Verdict  string `json:"verdict"`
	Note     string `json:"note"`
	Source   string `json:"source"`
}

// ProgramView is one declared program with its resolution state.
type ProgramView struct {
	Name        string   `json:"name"`
	Paths       []string `json:"paths"`
	Resolved    bool     `json:"resolved"`
	Executables int      `json:"executables"`
	Source      string   `json:"source"`
}

// Observation is one learned destination (the learned reply). Name is the name
// through which a compiled rule matched, otherwise the most recently learned
// name; it is absent when unknown. A named observation may have Addr empty,
// serialized as addr:"", because learning by name does not retain an address.
type Observation struct {
	Program  string `json:"program"`
	Path     string `json:"path"`
	Addr     string `json:"addr"`
	Name     string `json:"name,omitempty"`
	Protocol string `json:"protocol"`
	Port     int    `json:"port"`
	Count    int    `json:"count"`
	First    string `json:"first"`
	Last     string `json:"last"`
}

// DNSStatus reports whether the tap is on and its lifetime counters and current sizes.
// An off tap reports On false with Reason; Ignored is the sum of rejected answers.
type DNSStatus struct {
	On        bool   `json:"on"`
	Reason    string `json:"reason,omitempty"`
	Seen      uint64 `json:"seen"`
	Ignored   uint64 `json:"ignored"`
	Entries   uint64 `json:"entries"`
	Names     uint64 `json:"names"`
	Compiled  uint64 `json:"compiled"`
	Evictions uint64 `json:"evictions"`
}
