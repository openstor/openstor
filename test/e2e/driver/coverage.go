package main

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
)

type coverageReport struct {
	Endpoint string   `json:"endpoint"`
	Required []string `json:"required"`
	Passed   []string `json:"passed"`
	Missing  []string `json:"missing"`
}

type coverageRecorder struct {
	endpoint string
	passed   map[string]bool
}

func newCoverageRecorder(endpoint string) *coverageRecorder {
	return &coverageRecorder{endpoint: endpoint, passed: map[string]bool{}}
}

func (c *coverageRecorder) record(operation string) {
	c.passed[operation] = true
}

func (c *coverageRecorder) missing(required []string) []string {
	var out []string
	for _, operation := range required {
		if !c.passed[operation] {
			out = append(out, operation)
		}
	}
	sort.Strings(out)
	return out
}

func (c *coverageRecorder) report(required []string) coverageReport {
	missing := c.missing(required)
	missingSet := make(map[string]bool, len(missing))
	for _, operation := range missing {
		missingSet[operation] = true
	}
	passed := make([]string, 0, len(c.passed))
	for operation := range c.passed {
		if !missingSet[operation] {
			passed = append(passed, operation)
		}
	}
	sort.Strings(passed)
	if missing == nil {
		missing = []string{}
	}
	return coverageReport{
		Endpoint: c.endpoint,
		Required: append([]string{}, required...),
		Passed:   passed,
		Missing:  missing,
	}
}

func (c *coverageRecorder) write(path string, required []string) error {
	if path == "" {
		return nil
	}
	report := c.report(required)
	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if err := os.WriteFile(path, data, 0o644); err != nil {
		return fmt.Errorf("write coverage report: %w", err)
	}
	return nil
}

func requiredOperations() []string {
	operations := []string{
		// Root S3 routes.
		"listbuckets",
		"listennotification",
		// Bucket S3 routes.
		"deletebucket",
		"deletebucketencryption",
		"deletebucketlifecycle",
		"deletebucketpolicy",
		"deletebucketreplicationconfiguration",
		"deletebuckettagging",
		"deletebucketwebsite",
		"deletemultipleobjects",
		"getbucketaccelerate",
		"getbucketacl",
		"getbucketcors",
		"getbucketencryption",
		"getbucketlifecycle",
		"getbucketlocation",
		"getbucketlogging",
		"getbucketnotification",
		"getbucketobjectlockconfiguration",
		"getbucketpolicy",
		"getbucketreplicationconfiguration",
		"getbucketreplicationmetrics",
		"getbucketrequestpayment",
		"getbuckettagging",
		"getbucketversioning",
		"getbucketwebsite",
		"getpolicystatus",
		"headbucket",
		"listmultipartuploads",
		"listobjectsv1",
		"listobjectsv2",
		"listobjectsv2M",
		"listobjectversions",
		"postpolicybucket",
		"putbucket",
		"putbucketacl",
		"putbucketencryption",
		"putbucketlifecycle",
		"putbucketnotification",
		"putbucketobjectlockconfig",
		"putbucketpolicy",
		"putbucketreplicationconfiguration",
		"putbuckettagging",
		"putbucketversioning",
		// Object S3 routes.
		"abortmultipartupload",
		"completemutipartupload",
		"copyobject",
		"copyobjectpart",
		"deleteobject",
		"deleteobjecttagging",
		"getobject",
		"getobjectacl",
		"getobjectlegalhold",
		"getobjectretention",
		"getobjecttagging",
		"headobject",
		"listobjectparts",
		"newmultipartupload",
		"putobject",
		"putobjectacl",
		"putobjectlegalhold",
		"putobjectpart",
		"putobjectretention",
		"putobjecttagging",
		"restoreobject",
	}
	for _, rejected := range rejectedCases() {
		operations = append(operations, rejected.key)
	}
	sort.Strings(operations)
	return operations
}
