//go:build !darwin

package server

// RunSupervisor is a no-op outside Darwin, where process restart uses exec.
func RunSupervisor()                          {}
func runServerSupervisor()                    {}
func restartSupervisedProcess() (bool, error) { return false, nil }
