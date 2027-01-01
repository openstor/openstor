package main

import (
	"bytes"
	"context"
	"fmt"
	"net/url"
	"os"

	"github.com/openstor/openstor-sdk/v8/pkg/admin"
	iampolicy "github.com/openstor/openstor-sdk/v8/pkg/iampolicy"
)

func runIAMPolicyCommand(ctx context.Context, args []string) error {
	endpoint := args[0]
	accessKey := args[1]
	secretKey := args[2]
	policyName := args[3]
	policyFile := args[4]
	rootUser := os.Getenv("E2E_ROOT_USER")
	rootPassword := os.Getenv("E2E_ROOT_PASSWORD")
	if rootUser == "" || rootPassword == "" {
		return fmt.Errorf("E2E_ROOT_USER and E2E_ROOT_PASSWORD are required")
	}
	parsed, err := url.Parse(endpoint)
	if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return fmt.Errorf("invalid endpoint %q", endpoint)
	}
	secure := parsed.Scheme == "https"
	adminHost, adminSecure, err := resolveAdminTarget(parsed.Host, secure, os.Getenv("E2E_ADMIN_ENDPOINT"))
	if err != nil {
		return err
	}
	admin, err := admin.New(adminHost, rootUser, rootPassword, adminSecure)
	if err != nil {
		return fmt.Errorf("create admin client: %w", err)
	}
	transport, err := newHTTPTransport(os.Getenv("E2E_CACERT"))
	if err != nil {
		return err
	}
	admin.SetCustomTransport(transport)
	if err := admin.AddUser(ctx, accessKey, secretKey); err != nil {
		return fmt.Errorf("add user: %w", err)
	}
	policyData, err := os.ReadFile(policyFile)
	if err != nil {
		return fmt.Errorf("read policy: %w", err)
	}
	policy, err := iampolicy.ParseConfig(bytes.NewReader(policyData))
	if err != nil {
		return fmt.Errorf("parse policy: %w", err)
	}
	if err := admin.AddCannedPolicy(ctx, policyName, policy); err != nil {
		return fmt.Errorf("add canned policy: %w", err)
	}
	if err := admin.SetPolicy(ctx, policyName, accessKey, false); err != nil {
		return fmt.Errorf("set policy: %w", err)
	}
	return nil
}
