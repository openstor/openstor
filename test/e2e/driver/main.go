package main

import (
	"context"
	"errors"
	"fmt"
	"os"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	command := os.Args[1]
	if command == "webserver" {
		if len(os.Args) != 3 {
			usage()
			os.Exit(2)
		}
		if err := runWebhookServer(os.Args[2]); err != nil {
			fatal(err)
		}
		return
	}
	if command == "iam-policy" {
		if len(os.Args) != 7 {
			usage()
			os.Exit(2)
		}
		if err := runIAMPolicyCommand(context.Background(), os.Args[2:]); err != nil {
			fatal(err)
		}
		return
	}
	if command == "replication-setup" {
		if len(os.Args) != 7 {
			usage()
			os.Exit(2)
		}
		if err := runReplicationSetupCommand(context.Background(), os.Args[2:]); err != nil {
			fatal(err)
		}
		return
	}
	if command == "inspect-object-metadata" {
		if len(os.Args) != 5 {
			usage()
			os.Exit(2)
		}
		if err := runInspectObjectMetadata(os.Args[2:]); err != nil {
			fatal(err)
		}
		return
	}
	if len(os.Args) != 3 {
		usage()
		os.Exit(2)
	}
	endpoint := os.Args[2]
	ctx := context.Background()

	env, err := newEnvironment(endpoint)
	if err != nil {
		fatal(err)
	}

	switch command {
	case "wait":
		if err := waitReady(ctx, env); err != nil {
			fatal(err)
		}
		fmt.Println("ready")
	case "run":
		cov := newCoverageRecorder(env.endpoint)
		runErr := runAllOperations(ctx, env, cov)
		required := requiredOperations()
		if err := cov.write(os.Getenv("E2E_COVERAGE_FILE"), required); err != nil {
			fatal(err)
		}
		if runErr != nil {
			fatal(runErr)
		}
		missing := cov.missing(required)
		if len(missing) > 0 {
			fatal(fmt.Errorf("uncovered S3 operations: %v", missing))
		}
		fmt.Printf("covered %d S3 operations and negative checks\n", len(required))
	case "verify":
		if err := verifyPersistence(ctx, env); err != nil {
			fatal(err)
		}
		fmt.Println("persistence verified after rolling restart")
	default:
		usage()
		os.Exit(2)
	}
}

func runAllOperations(ctx context.Context, env *environment, cov *coverageRecorder) error {
	if err := runBucketOperations(ctx, env, cov); err != nil {
		return err
	}
	if err := runObjectOperations(ctx, env, cov); err != nil {
		return err
	}
	if err := checkRejectedOperations(ctx, env, cov); err != nil {
		return err
	}
	return nil
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: openstor-e2e-driver <wait|run|verify> <https://host:port>")
	fmt.Fprintln(os.Stderr, "       openstor-e2e-driver webserver <listen-address>")
	fmt.Fprintln(os.Stderr, "       openstor-e2e-driver iam-policy <endpoint> <access-key> <secret-key> <policy-name> <policy-file>")
	fmt.Fprintln(os.Stderr, "       openstor-e2e-driver replication-setup <source-endpoint> <target-endpoint> <remote-endpoint> <source-bucket> <target-bucket>")
	fmt.Fprintln(os.Stderr, "       openstor-e2e-driver inspect-object-metadata <disk-root> <bucket> <key>")
}

func fatal(err error) {
	if errors.Is(err, context.Canceled) {
		fmt.Fprintln(os.Stderr, "driver: canceled")
		os.Exit(1)
	}
	fmt.Fprintln(os.Stderr, "driver:", err)
	os.Exit(1)
}
