package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"time"

	openstor "github.com/openstor/openstor-sdk/v8"
	"github.com/openstor/openstor-sdk/v8/pkg/admin"
	"github.com/openstor/openstor-sdk/v8/pkg/credentials"
)

const defaultWebhookToken = "e2e-token"

type environment struct {
	endpoint string
	secure   bool
	user     string
	password string
	client   *openstor.Client
	core     *openstor.Core
	admin    *admin.AdminClient
	raw      *rawClient
	http     *http.Client
}

func newHTTPTransport(caPath string) (*http.Transport, error) {
	transport := &http.Transport{}
	if caPath == "" {
		return transport, nil
	}
	ca, err := os.ReadFile(caPath)
	if err != nil {
		return nil, fmt.Errorf("read CA certificate: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		return nil, errors.New("failed to parse CA certificate")
	}
	transport.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	return transport, nil
}

// resolveAdminTarget returns the management-listener host and scheme for Admin API
// calls. Admin APIs live on --console-address, never on the S3 listener. When
// override is empty, fall back to E2E_ADMIN_ENDPOINT, then to the S3 endpoint.
func resolveAdminTarget(s3Host string, s3Secure bool, override string) (string, bool, error) {
	raw := strings.TrimSpace(override)
	if raw == "" {
		raw = strings.TrimSpace(os.Getenv("E2E_ADMIN_ENDPOINT"))
	}
	if raw == "" {
		return s3Host, s3Secure, nil
	}
	if strings.Contains(raw, "://") {
		u, err := url.Parse(raw)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return "", false, fmt.Errorf("invalid admin endpoint %q", raw)
		}
		return u.Host, u.Scheme == "https", nil
	}
	host := strings.TrimRight(raw, "/")
	if host == "" || strings.ContainsAny(host, " \t\r\n") {
		return "", false, fmt.Errorf("invalid admin endpoint host %q", raw)
	}
	return host, s3Secure, nil
}

func newEnvironment(endpoint string) (*environment, error) {
	return newEnvironmentWithAdmin(endpoint, "")
}

func newEnvironmentWithAdmin(endpoint, adminOverride string) (*environment, error) {
	parsed, err := url.Parse(endpoint)
	if err != nil {
		return nil, fmt.Errorf("parse endpoint: %w", err)
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return nil, fmt.Errorf("endpoint %q must include http:// or https://", endpoint)
	}
	if parsed.Host == "" {
		return nil, fmt.Errorf("endpoint %q has no host", endpoint)
	}

	user := os.Getenv("E2E_ROOT_USER")
	password := os.Getenv("E2E_ROOT_PASSWORD")
	if user == "" || password == "" {
		return nil, errors.New("E2E_ROOT_USER and E2E_ROOT_PASSWORD are required")
	}

	transport, err := newHTTPTransport(os.Getenv("E2E_CACERT"))
	if err != nil {
		return nil, err
	}

	secure := parsed.Scheme == "https"
	opts := &openstor.Options{
		Creds:     credentials.NewStaticV4(user, password, ""),
		Secure:    secure,
		Transport: transport,
	}
	client, err := openstor.New(parsed.Host, opts)
	if err != nil {
		return nil, fmt.Errorf("create S3 client: %w", err)
	}
	core, err := openstor.NewCore(parsed.Host, opts)
	if err != nil {
		return nil, fmt.Errorf("create S3 core client: %w", err)
	}
	adminHost, adminSecure, err := resolveAdminTarget(parsed.Host, secure, adminOverride)
	if err != nil {
		return nil, err
	}
	admin, err := admin.New(adminHost, user, password, adminSecure)
	if err != nil {
		return nil, fmt.Errorf("create admin client: %w", err)
	}
	admin.SetCustomTransport(transport)

	baseURL := parsed.Scheme + "://" + parsed.Host
	httpClient := &http.Client{Transport: transport}
	raw, err := newRawClient(baseURL, user, password, httpClient)
	if err != nil {
		return nil, err
	}

	return &environment{
		endpoint: parsed.Host,
		secure:   secure,
		user:     user,
		password: password,
		client:   client,
		core:     core,
		admin:    admin,
		raw:      raw,
		http:     httpClient,
	}, nil
}

func waitReady(ctx context.Context, env *environment) error {
	for attempt := 0; attempt < 120; attempt++ {
		listCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		_, listErr := env.client.ListBuckets(listCtx)
		cancel()
		if listErr == nil {
			infoCtx, infoCancel := context.WithTimeout(ctx, 5*time.Second)
			info, infoErr := env.admin.ServerInfo(infoCtx)
			infoCancel()
			if infoErr == nil && len(info.Servers) == 4 && uniqueOnlineDisks(info.Servers) == 4 {
				return nil
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
	return errors.New("cluster did not become ready with four nodes and four online disks")
}

func uniqueOnlineDisks(servers []admin.ServerProperties) int {
	seen := map[string]struct{}{}
	for _, server := range servers {
		for _, disk := range server.Disks {
			if !strings.EqualFold(disk.State, "ok") && !strings.EqualFold(disk.State, "online") {
				continue
			}
			key := disk.UUID
			if key == "" {
				key = disk.Endpoint + "|" + disk.DrivePath
			}
			seen[key] = struct{}{}
		}
	}
	return len(seen)
}

func webhookURL() string {
	if value := os.Getenv("E2E_WEBHOOK_URL"); value != "" {
		return value
	}
	return "http://127.0.0.1:18080/hook"
}

func webhookToken() string {
	if value := os.Getenv("E2E_WEBHOOK_TOKEN"); value != "" {
		return value
	}
	return defaultWebhookToken
}

func webhookStatusURL(suffix string) string {
	u, err := url.Parse(webhookURL())
	if err != nil {
		return "http://127.0.0.1:18080" + suffix
	}
	u.Path = strings.TrimSuffix(u.Path, "/hook") + suffix
	u.RawQuery = ""
	return u.String()
}

func runWebhookServer(addr string) error {
	token := webhookToken()
	var count atomic.Int64
	var last atomic.Value
	last.Store("")

	mux := http.NewServeMux()
	mux.HandleFunc("/hook", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusOK)
			return
		}
		body, _ := io.ReadAll(r.Body)
		if token != "" && r.Header.Get("Authorization") != "Bearer "+token {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		last.Store(string(body))
		count.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	mux.HandleFunc("/count", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintf(w, "%d", count.Load())
	})
	mux.HandleFunc("/last", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(last.Load().(string)))
	})
	mux.HandleFunc("/health", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	server := &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	err := server.ListenAndServe()
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func webhookHTTPClient() *http.Client {
	return &http.Client{Timeout: 5 * time.Second}
}

func webhookCount() (int64, error) {
	resp, err := webhookHTTPClient().Get(webhookStatusURL("/count"))
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return 0, err
	}
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("webhook count status %s", resp.Status)
	}
	var count int64
	if _, err := fmt.Sscanf(strings.TrimSpace(string(body)), "%d", &count); err != nil {
		return 0, err
	}
	return count, nil
}

func lastWebhookBody() (string, error) {
	resp, err := webhookHTTPClient().Get(webhookStatusURL("/last"))
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", err
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("webhook last status %s", resp.Status)
	}
	return string(body), nil
}

func waitForWebhook(ctx context.Context, before int64, contains string) error {
	for attempt := 0; attempt < 75; attempt++ {
		count, err := webhookCount()
		if err == nil && count > before {
			last, lastErr := lastWebhookBody()
			if lastErr == nil && (contains == "" || strings.Contains(last, contains)) {
				return nil
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
	}
	return fmt.Errorf("webhook did not receive event %q", contains)
}

func patternData(size int, seed byte) []byte {
	out := make([]byte, size)
	for i := range out {
		out[i] = byte((int(seed) + i*31) % 251)
	}
	return out
}

func putBytes(ctx context.Context, client *openstor.Client, bucket, key string, data []byte, opts openstor.PutObjectOptions) error {
	_, err := client.PutObject(ctx, bucket, key, bytes.NewReader(data), int64(len(data)), opts)
	return err
}

func readObject(ctx context.Context, client *openstor.Client, bucket, key string, opts openstor.GetObjectOptions) ([]byte, error) {
	obj, err := client.GetObject(ctx, bucket, key, opts)
	if err != nil {
		return nil, err
	}
	data, readErr := io.ReadAll(obj)
	closeErr := obj.Close()
	if readErr != nil {
		return nil, readErr
	}
	if closeErr != nil {
		return nil, closeErr
	}
	return data, nil
}

func expectBytes(ctx context.Context, client *openstor.Client, bucket, key string, want []byte, opts openstor.GetObjectOptions) error {
	got, err := readObject(ctx, client, bucket, key, opts)
	if err != nil {
		return fmt.Errorf("get %s/%s: %w", bucket, key, err)
	}
	if !bytes.Equal(got, want) {
		return fmt.Errorf("content mismatch for %s/%s: got %d bytes, want %d", bucket, key, len(got), len(want))
	}
	return nil
}

func ssecKey() []byte {
	sum := sha256.Sum256([]byte("openstor-e2e-ssec-key"))
	return sum[:]
}

func signedQuery(pairs ...string) url.Values {
	out := url.Values{}
	for i := 0; i < len(pairs); i += 2 {
		value := ""
		if i+1 < len(pairs) {
			value = pairs[i+1]
		}
		out.Set(pairs[i], value)
	}
	return out
}
