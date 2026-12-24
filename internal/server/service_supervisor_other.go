//go:build !darwin

package server

func runServerSupervisor()                    {}
func restartSupervisedProcess() (bool, error) { return false, nil }
