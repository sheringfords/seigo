package main

import (
	"errors"
	"os"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/envfile"
)

// loadEnv reads an environment file. One that nobody named may be missing. No
// child process gets what stands in it.
func loadEnv(path string, required bool) error {
	names, err := envfile.Load(path)
	if errors.Is(err, os.ErrNotExist) && !required {
		return nil
	}
	config.RegisterBrokerSecretEnv(names...)
	return err
}

// loadDefaultEnv is for commands that only report what is set.
func loadDefaultEnv() error {
	path, err := envfile.Default()
	if err != nil {
		return nil
	}
	return loadEnv(path, false)
}
