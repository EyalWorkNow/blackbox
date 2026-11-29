// Package landlock applies a Linux Landlock ruleset to the calling thread before it execs
// the agent. It is used only by cmd/bbinit inside the sandbox; it is a second layer under
// the container boundary, not the boundary itself. The implementation is Linux-only.
package landlock
