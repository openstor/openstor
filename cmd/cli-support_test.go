package cmd

import (
	"bytes"
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/openstor/openstor/internal/clisupport"
	"github.com/openstor/openstor/internal/server"
	"github.com/urfave/cli/v3"
)

func TestCLICommandStateIsolation(t *testing.T) {
	for _, value := range []string{":19001", ":19002"} {
		app := newApp("openstor")
		app.Commands[0].Action = func(_ context.Context, command *cli.Command) error {
			if command.String("address") != value {
				t.Fatalf("address: got %q, want %q", command.String("address"), value)
			}
			return nil
		}
		if err := clisupport.Run(context.Background(), app, []string{"openstor", "server", "--address", value, "disk"}); err != nil {
			t.Fatal(err)
		}
	}
	app := newApp("openstor")
	app.Commands[0].Action = func(_ context.Context, command *cli.Command) error {
		if command.IsSet("address") || command.String("address") != ":"+server.GlobalOpenStorDefaultPort {
			t.Fatalf("a previous command leaked address state")
		}
		return nil
	}
	if err := clisupport.Run(context.Background(), app, []string{"openstor", "server", "disk"}); err != nil {
		t.Fatal(err)
	}
}

func TestCLIServerEndpointSources(t *testing.T) {
	for _, test := range []struct {
		name, argsEnv string
		want          []string
	}{
		{"CLI", "", []string{"disk1", "disk2"}},
		{"args precedence", "new1 new2", []string{"new1", "new2"}},
		{"whitespace is selected", "  ", []string{}},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Setenv("OPENSTOR_ARGS", test.argsEnv)
			app := newApp("openstor")
			app.Commands[0].Action = func(_ context.Context, command *cli.Command) error {
				if got := serverCmdArgs(command); !reflect.DeepEqual(got, test.want) {
					t.Fatalf("endpoints: got %#v, want %#v", got, test.want)
				}
				return nil
			}
			if err := clisupport.Run(context.Background(), app, []string{"openstor", "server", "disk1", "disk2"}); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestCLIHelpAndUsageStreams(t *testing.T) {
	app := newApp("openstor")
	var output, errorOutput bytes.Buffer
	app.Writer, app.ErrWriter = &output, &errorOutput
	if err := clisupport.Run(context.Background(), app, []string{"openstor", "server", "--help"}); err != nil {
		var exit cli.ExitCoder
		if !errors.As(err, &exit) || exit.ExitCode() != 0 {
			t.Fatal(err)
		}
	}
	if !strings.Contains(output.String(), "openstor server") || !strings.Contains(output.String(), "OPENSTOR_ROOT_USER") || strings.Contains(output.String(), "<no value>") || errorOutput.Len() != 0 {
		t.Fatalf("invalid help streams: stdout=%q stderr=%q", output.String(), errorOutput.String())
	}
	output.Reset()
	app = newApp("openstor")
	app.Writer, app.ErrWriter = &output, &errorOutput
	if err := clisupport.Run(context.Background(), app, []string{"openstor", "server", "--unknown"}); err == nil {
		t.Fatal("unknown flag accepted")
	}
	if !strings.HasPrefix(output.String(), "Incorrect Usage:") || strings.Contains(output.String(), "EXAMPLES:") || errorOutput.Len() != 0 {
		t.Fatalf("invalid usage streams: stdout=%q stderr=%q", output.String(), errorOutput.String())
	}
}

func TestCLIVersionValueAndChildParsing(t *testing.T) {
	for _, test := range []struct {
		name    string
		args    []string
		version bool
		child   bool
	}{
		{"true stops before invalid child", []string{"--version", "server", "--unknown"}, true, false},
		{"false executes child", []string{"--version=false", "server", "disk"}, false, true},
		{"false has ordinary root behavior", []string{"--version=false"}, false, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			app := newApp("openstor")
			var output, errorOutput bytes.Buffer
			app.Writer, app.ErrWriter = &output, &errorOutput
			childCalled := false
			app.Commands[0].Action = func(context.Context, *cli.Command) error {
				childCalled = true
				return nil
			}
			err := clisupport.Run(context.Background(), app, append([]string{"openstor"}, test.args...))
			if test.version {
				var exit cli.ExitCoder
				if !errors.As(err, &exit) || exit.ExitCode() != 0 || output.String() != "openstor version "+ReleaseTag+"\n" {
					t.Fatalf("version: error=%v, stdout=%q", err, output.String())
				}
			} else if err != nil {
				t.Fatal(err)
			}
			if childCalled != test.child || errorOutput.Len() != 0 {
				t.Fatalf("child=%v, stderr=%q", childCalled, errorOutput.String())
			}
		})
	}
}
