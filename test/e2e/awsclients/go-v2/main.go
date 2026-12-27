package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"runtime"
	"runtime/debug"
	"sort"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
)

type scenarioResult struct {
	Name    string         `json:"name"`
	Status  string         `json:"status"`
	Tags    []string       `json:"tags,omitempty"`
	Details map[string]any `json:"details,omitempty"`
	Error   string         `json:"error,omitempty"`
}

type runResult struct {
	Client        string           `json:"client"`
	ClientVersion string           `json:"clientVersion"`
	ServerCommit  string           `json:"serverCommit"`
	Endpoint      string           `json:"endpoint"`
	Topology      string           `json:"topology"`
	Suite         string           `json:"suite"`
	Region        string           `json:"region"`
	StartedAt     string           `json:"startedAt"`
	FinishedAt    string           `json:"finishedAt"`
	Scenarios     []scenarioResult `json:"scenarios"`
}

type environment struct {
	endpoint                string
	accessKey               string
	secretKey               string
	region                  string
	topology                string
	suite                   string
	prefix                  string
	results                 string
	caCert                  string
	driverBin               string
	rootUser                string
	rootPass                string
	iamUser                 string
	iamSecret               string
	serverComm              string
	sourceEndpoint          string
	sourceBucket            string
	targetBucket            string
	faultLog                string
	controlFile             string
	sourceDiskDirs          string
	expectedSourceETag      string
	expectedSourceVersionID string
	client                  *s3.Client
	httpClient              *http.Client
}

func mustEnv(name string) string {
	value := strings.TrimSpace(os.Getenv(name))
	if value == "" {
		fmt.Fprintf(os.Stderr, "go-v2: required environment variable %s is missing\n", name)
		os.Exit(2)
	}
	return value
}

func loadEnvironment() (*environment, error) {
	env := &environment{
		endpoint:                strings.TrimRight(mustEnv("E2E_CLIENT_ENDPOINT"), "/"),
		accessKey:               mustEnv("E2E_CLIENT_ACCESS_KEY"),
		secretKey:               mustEnv("E2E_CLIENT_SECRET_KEY"),
		region:                  mustEnv("E2E_CLIENT_REGION"),
		topology:                mustEnv("E2E_CLIENT_TOPOLOGY"),
		suite:                   mustEnv("E2E_CLIENT_SUITE"),
		prefix:                  mustEnv("E2E_CLIENT_PREFIX"),
		results:                 mustEnv("E2E_CLIENT_RESULTS"),
		caCert:                  os.Getenv("E2E_CLIENT_CACERT"),
		driverBin:               os.Getenv("E2E_DRIVER_BIN"),
		rootUser:                os.Getenv("E2E_ROOT_USER"),
		rootPass:                os.Getenv("E2E_ROOT_PASSWORD"),
		iamUser:                 os.Getenv("E2E_IAM_USER"),
		iamSecret:               os.Getenv("E2E_IAM_SECRET"),
		serverComm:              os.Getenv("E2E_SERVER_COMMIT"),
		sourceEndpoint:          strings.TrimRight(os.Getenv("E2E_REPLICATION_SOURCE_ENDPOINT"), "/"),
		sourceBucket:            os.Getenv("E2E_REPLICATION_SOURCE_BUCKET"),
		targetBucket:            os.Getenv("E2E_REPLICATION_TARGET_BUCKET"),
		faultLog:                os.Getenv("E2E_REPLICATION_FAULT_LOG"),
		controlFile:             os.Getenv("E2E_REPLICATION_CONTROL_FILE"),
		sourceDiskDirs:          os.Getenv("E2E_REPLICATION_SOURCE_DISK_DIRS"),
		expectedSourceETag:      os.Getenv("E2E_REPLICATION_EXPECTED_SOURCE_ETAG"),
		expectedSourceVersionID: os.Getenv("E2E_REPLICATION_EXPECTED_SOURCE_VERSION_ID"),
	}
	if env.serverComm == "" {
		env.serverComm = "unknown"
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	if env.caCert != "" {
		pem, err := os.ReadFile(env.caCert)
		if err != nil {
			return nil, fmt.Errorf("read E2E_CLIENT_CACERT: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("failed to parse E2E_CLIENT_CACERT")
		}
		transport.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	}
	rt := http.RoundTripper(transport)
	if os.Getenv("E2E_DEBUG_BODY") != "" {
		rt = &debugTransport{next: rt}
	}
	env.httpClient = &http.Client{Transport: rt}
	cfg, err := config.LoadDefaultConfig(context.Background(),
		config.WithRegion(env.region),
		config.WithCredentialsProvider(credentials.NewStaticCredentialsProvider(env.accessKey, env.secretKey, "")),
		config.WithHTTPClient(env.httpClient),
	)
	if err != nil {
		return nil, fmt.Errorf("load AWS config: %w", err)
	}
	env.client = s3.NewFromConfig(cfg, func(o *s3.Options) {
		o.BaseEndpoint = aws.String(env.endpoint)
		o.UsePathStyle = true
	})
	return env, nil
}

func clientVersion() string {
	parts := []string{"aws-sdk-go-v2", runtime.Version()}
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, dep := range info.Deps {
			if dep.Path == "github.com/aws/aws-sdk-go-v2" ||
				dep.Path == "github.com/aws/aws-sdk-go-v2/service/s3" ||
				dep.Path == "github.com/aws/aws-sdk-go-v2/feature/s3/manager" ||
				dep.Path == "github.com/aws/aws-sdk-go-v2/config" ||
				dep.Path == "github.com/aws/aws-sdk-go-v2/credentials" {
				parts = append(parts, dep.Path+"@"+dep.Version)
			}
		}
	}
	sort.Strings(parts[1:])
	return strings.Join(parts, " ")
}

func main() {
	if len(os.Args) == 2 && os.Args[1] == "--version" {
		fmt.Println(clientVersion())
		return
	}
	env, err := loadEnvironment()
	if err != nil {
		fmt.Fprintln(os.Stderr, "go-v2:", err)
		os.Exit(2)
	}
	result := runResult{
		Client:        "aws-sdk-go-v2",
		ClientVersion: clientVersion(),
		ServerCommit:  env.serverComm,
		Endpoint:      env.endpoint,
		Topology:      env.topology,
		Suite:         env.suite,
		Region:        env.region,
		StartedAt:     time.Now().UTC().Format(time.RFC3339),
		Scenarios:     []scenarioResult{},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()

	run := func(name string, fn func(context.Context) ([]string, map[string]any, error)) {
		fmt.Fprintf(os.Stderr, "go-v2: running %s\n", name)
		tags, details, err := fn(ctx)
		res := scenarioResult{Name: name, Status: "passed", Tags: tags, Details: details}
		if err != nil {
			res.Status = "failed"
			res.Error = err.Error()
		}
		result.Scenarios = append(result.Scenarios, res)
		if err != nil {
			fmt.Fprintf(os.Stderr, "go-v2: FAILED %s: %v\n", name, err)
		}
	}

	switch env.suite {
	case "full":
		run("default-put-get", func(ctx context.Context) ([]string, map[string]any, error) {
			return scenarioDefaultPutGet(ctx, env)
		})
		run("default-multipart", func(ctx context.Context) ([]string, map[string]any, error) {
			return scenarioDefaultMultipart(ctx, env)
		})
		run("response-validation", func(ctx context.Context) ([]string, map[string]any, error) {
			return scenarioResponseValidation(ctx, env)
		})
		run("listings", func(ctx context.Context) ([]string, map[string]any, error) {
			return scenarioListings(ctx, env)
		})
		run("attributes", func(ctx context.Context) ([]string, map[string]any, error) {
			return scenarioAttributes(ctx, env)
		})
		run("getpart", func(ctx context.Context) ([]string, map[string]any, error) {
			return scenarioGetPart(ctx, env)
		})
		run("all-ten-algorithms", func(ctx context.Context) ([]string, map[string]any, error) {
			return scenarioAllTenAlgorithms(ctx, env)
		})
		run("trailer-signed", func(ctx context.Context) ([]string, map[string]any, error) {
			return scenarioSignedTrailer(ctx, env)
		})
		run("conditional-copy-completion-delete", func(ctx context.Context) ([]string, map[string]any, error) {
			return scenarioConditionals(ctx, env)
		})
		run("delete-objects-checksum-etag", func(ctx context.Context) ([]string, map[string]any, error) {
			return scenarioDeleteObjectsChecksumETag(ctx, env)
		})
		run("multipart-versionid", func(ctx context.Context) ([]string, map[string]any, error) {
			return scenarioMultipartVersionID(ctx, env)
		})
		run("iam-modern-allow-deny", func(ctx context.Context) ([]string, map[string]any, error) {
			return scenarioIAMModernAllowDeny(ctx, env)
		})
		run("negative-no-mutation", func(ctx context.Context) ([]string, map[string]any, error) {
			return scenarioNegativeNoMutation(ctx, env)
		})
		if env.topology == "single-pool" {
			run("event-hold", func(ctx context.Context) ([]string, map[string]any, error) {
				return scenarioEventHold(ctx, env)
			})
		}
	case "restart-prepare":
		run("restart-prepare", func(ctx context.Context) ([]string, map[string]any, error) {
			return scenarioRestartPrepare(ctx, env)
		})
	case "restart-verify":
		run("restart-verify", func(ctx context.Context) ([]string, map[string]any, error) {
			return scenarioRestartVerify(ctx, env)
		})
	case "topology":
		topoKey := strings.ReplaceAll(env.topology, "-", "")
		name := fmt.Sprintf("topology-%s-501", topoKey)
		run(name, func(ctx context.Context) ([]string, map[string]any, error) {
			return scenarioTopologyUnsupported(ctx, env)
		})
	case "replication-source-large":
		run("replication-source-large-multipart", func(ctx context.Context) ([]string, map[string]any, error) {
			return scenarioReplicationSourceLarge(ctx, env)
		})
	case "replication-source-event":
		run("replication-source-event-hold", func(ctx context.Context) ([]string, map[string]any, error) {
			return scenarioReplicationSourceEvent(ctx, env)
		})
	case "replication-source-ssec":
		run("replication-source-ssec", func(ctx context.Context) ([]string, map[string]any, error) {
			return scenarioReplicationSourceSSEC(ctx, env)
		})
	case "replication-target-large":
		run("replication-target-large-stability-retry", func(ctx context.Context) ([]string, map[string]any, error) {
			return scenarioReplicationTargetLarge(ctx, env)
		})
	case "replication-target-event-release":
		run("replication-event-hold-release", func(ctx context.Context) ([]string, map[string]any, error) {
			return scenarioReplicationEventRelease(ctx, env)
		})
	case "replication-target-ssec":
		run("replication-ssec-excluded", func(ctx context.Context) ([]string, map[string]any, error) {
			return scenarioReplicationTargetSSEC(ctx, env)
		})
	default:
		fmt.Fprintf(os.Stderr, "go-v2: unknown suite %q\n", env.suite)
		os.Exit(2)
	}

	result.FinishedAt = time.Now().UTC().Format(time.RFC3339)
	if err := writeResults(env.results, result); err != nil {
		fmt.Fprintln(os.Stderr, "go-v2:", err)
		os.Exit(2)
	}
	failed := false
	for _, scenario := range result.Scenarios {
		if scenario.Status != "passed" {
			failed = true
		}
	}
	if failed {
		os.Exit(1)
	}
}

func writeResults(path string, result runResult) error {
	data, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal results: %w", err)
	}
	data = append(data, '\n')
	if err := os.WriteFile(path, data, 0o644); err != nil {
		return fmt.Errorf("write results %s: %w", path, err)
	}
	return nil
}

type debugTransport struct{ next http.RoundTripper }

func (d *debugTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Body != nil {
		data, err := io.ReadAll(req.Body)
		if err == nil {
			fmt.Fprintf(os.Stderr, "DEBUG %s %s headers=%v bodylen=%d body=%q\n", req.Method, req.URL.String(), req.Header, len(data), string(data[:min(len(data), 300)]))
			req.Body = io.NopCloser(bytes.NewReader(data))
			req.ContentLength = int64(len(data))
		}
	}
	return d.next.RoundTrip(req)
}
