//go:build !goexperiment.runtimesecret

package main

func withSecret(work func() error) error {
	return work()
}
