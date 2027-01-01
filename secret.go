//go:build goexperiment.runtimesecret

package main

import "runtime/secret"

func withSecret(work func() error) error {
	var err error

	secret.Do(func() {
		err = work()
	})

	return err
}
