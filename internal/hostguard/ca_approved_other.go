//go:build !linux

package hostguard

// There is no long-running privileged helper outside Linux: every apply is
// administrator-authorised, so there is no approval to record.

// ApplyAuthorized is the elevated apply.
func ApplyAuthorized(spec Spec) error { return Apply(spec) }

// HandOverToHelper is a no-op outside Linux.
func HandOverToHelper(Spec) error { return nil }

func approveCAIfRoot(string, int) error { return nil }
