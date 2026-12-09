// Command vulnobs-discover lists the container images running in the cluster
// and writes the inputs for the Vulnobs scan CronJob: the images to scan with
// their /ingest query strings, and the /prune request that drops assets no
// longer running. It also notes which images run behind NetworkPolicies, for
// the app to rank their findings by. It runs in the scan job with a service
// account that can list pods and network policies.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/rupeshkoushik07/grafana-vulnobs/scanner/pkg/discover"
)

func main() {
	exclude := flag.String("exclude-namespaces", "kube-system,kube-public,kube-node-lease",
		"comma-separated namespaces whose pods are not scanned")
	targetsPath := flag.String("targets", "/work/targets.tsv", "file to write image and ingest query lines to")
	prunePath := flag.String("prune", "/work/prune.json", "file to write the /prune request body to")
	saDir := flag.String("serviceaccount-dir", "/var/run/secrets/kubernetes.io/serviceaccount",
		"directory holding the service account token and ca.crt")
	flag.Parse()

	if err := run(*exclude, *targetsPath, *prunePath, *saDir); err != nil {
		log.Fatalf("vulnobs-discover: %v", err)
	}
}

func run(exclude, targetsPath, prunePath, saDir string) error {
	client, err := discover.InCluster(filepath.Join(saDir, "token"), filepath.Join(saDir, "ca.crt"))
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	// Not being allowed to read NetworkPolicies must not stop the scan: without
	// them findings are ranked on what is known about the vulnerability alone.
	policies, err := client.NetworkPolicies(ctx)
	if err != nil {
		fmt.Printf("no network controls recorded: %v\n", err)
	}
	images, err := client.Images(ctx, strings.Split(exclude, ","), policies)
	if err != nil {
		return err
	}

	targets, err := os.Create(targetsPath)
	if err != nil {
		return err
	}
	if err := discover.WriteTargets(targets, images); err != nil {
		_ = targets.Close()
		return err
	}
	if err := targets.Close(); err != nil {
		return err
	}

	body, err := discover.PruneRequest(images)
	if err != nil {
		return err
	}
	if err := os.WriteFile(prunePath, body, 0o644); err != nil {
		return err
	}

	fmt.Printf("found %d images outside namespaces [%s]\n", len(images), exclude)
	for _, img := range images {
		line := img.Asset()
		if img.ScanRef != img.Ref {
			_, digest, _ := strings.Cut(img.ScanRef, "@")
			line = fmt.Sprintf("%s pinned to %s", img.Asset(), digest)
		}
		fmt.Printf("  %s (%s)\n", line, strings.Join(img.Namespaces, ", "))
		for _, c := range img.Controls {
			fmt.Printf("    %s by %s %s\n", c.Type, c.Kind, strings.Join(c.Names, ", "))
		}
	}
	return nil
}
