//go:build mage
// +build mage

package main

import (
	"errors"
	"io/fs"
	"os"

	// mage:import
	build "github.com/grafana/grafana-plugin-sdk-go/build"
)

// Default configures the default target.
var Default = build.BuildAll

// nestedDatasource points the SDK's build at the nested data source: its Go
// code is in pkg/datasource, its plugin.json in src/datasource, and its
// binaries belong in dist/datasource.
func nestedDatasource() error {
	return build.SetBeforeBuildCallback(func(cfg build.Config) (build.Config, error) {
		cfg.RootPackagePath = "./pkg/datasource"
		cfg.PluginJSONPath = "src/datasource"
		cfg.OutputBinaryPath = "dist/datasource"
		return cfg, nil
	})
}

// dropNestedManifest removes the build manifest the SDK writes next to every
// binary. The package ships one, in dist, and it lists the Go files of both
// backends.
func dropNestedManifest() error {
	if err := os.Remove("dist/datasource/go_plugin_build_manifest"); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// Datasource builds the nested data source backend for every platform the app
// backend is built for.
func Datasource() error {
	if err := nestedDatasource(); err != nil {
		return err
	}
	b := build.Build{}
	for _, target := range []func() error{b.Linux, b.LinuxARM, b.LinuxARM64, b.Darwin, b.DarwinARM64, b.Windows} {
		if err := target(); err != nil {
			return err
		}
	}
	return dropNestedManifest()
}

// DatasourceFor builds the nested data source backend for one platform, for
// example "mage datasourceFor linux arm64".
func DatasourceFor(goos, goarch string) error {
	if err := nestedDatasource(); err != nil {
		return err
	}
	if err := (build.Build{}).Custom(goos, goarch); err != nil {
		return err
	}
	return dropNestedManifest()
}
