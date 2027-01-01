/*
 * MinIO Cloud Storage, (C) 2015-2019 MinIO, Inc.
 * Modifications and additions (C) 2025-2026 soulteary, https://github.com/openstor/openstor
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package cmd

import (
	"context"
	"path/filepath"
	"strings"

	"github.com/openstor/openstor/internal/server"
	"github.com/urfave/cli/v3"
)

// ServerFlags returns fresh server-specific flag definitions.
func ServerFlags() []cli.Flag {
	return []cli.Flag{
		&cli.StringFlag{
			Local: true,
			Name:  "address",
			Value: ":" + server.GlobalOpenStorDefaultPort,
			Usage: "bind to a specific ADDRESS:PORT, ADDRESS can be an IP or hostname",
		},
		&cli.StringFlag{
			Local: true,
			Name:  "console-address",
			Value: "",
			Usage: "bind the native management listener (Admin, Console, OIDC) to ADDRESS:PORT; omitted disables management",
		},
		&cli.StringFlag{
			Local: true,
			Name:  "console-certs-dir",
			Value: "",
			Usage: "path to a separate certs directory for the management listener (requires --console-address)",
		},
	}
}

func newServerCommand() *cli.Command {
	return &cli.Command{
		Name:   "server",
		Usage:  "start object storage server",
		Flags:  append(ServerFlags(), GlobalFlags()...),
		Action: serverMain,
		CustomHelpTemplate: `NAME:
  {{.HelpName}} - {{.Usage}}

USAGE:
  {{.HelpName}} {{if .VisibleFlags}}[FLAGS] {{end}}DIR1 [DIR2..]
  {{.HelpName}} {{if .VisibleFlags}}[FLAGS] {{end}}DIR{1...64}
  {{.HelpName}} {{if .VisibleFlags}}[FLAGS] {{end}}DIR{1...64} DIR{65...128}

DIR:
  DIR points to a directory on a filesystem. When you want to combine
  multiple drives into a single large system, pass one directory per
  filesystem separated by space. You may also use a '...' convention
  to abbreviate the directory arguments. Remote directories in a
  distributed setup are encoded as HTTP(s) URIs.
{{if .VisibleFlags}}
FLAGS:
  {{range .VisibleFlags}}{{.}}
  {{end}}{{end}}
EXAMPLES:
  1. Start openstor server on "/home/shared" directory.
     {{.Prompt}} {{.HelpName}} /home/shared

  2. Start single node server with 64 local drives "/mnt/data1" to "/mnt/data64".
     {{.Prompt}} {{.HelpName}} /mnt/data{1...64}

  3. Start distributed openstor server on an 32 node setup with 32 drives each, run following command on all the nodes
     {{.Prompt}} {{.EnvVarSetCommand}} OPENSTOR_ROOT_USER{{.AssignmentOperator}}openstor
     {{.Prompt}} {{.EnvVarSetCommand}} OPENSTOR_ROOT_PASSWORD{{.AssignmentOperator}}openstorstorage
     {{.Prompt}} {{.HelpName}} http://node{1...32}.example.com/mnt/export{1...32}

  4. Start distributed openstor server in an expanded setup, run the following command on all the nodes
     {{.Prompt}} {{.EnvVarSetCommand}} OPENSTOR_ROOT_USER{{.AssignmentOperator}}openstor
     {{.Prompt}} {{.EnvVarSetCommand}} OPENSTOR_ROOT_PASSWORD{{.AssignmentOperator}}openstorstorage
     {{.Prompt}} {{.HelpName}} http://node{1...16}.example.com/mnt/export{1...32} \
            http://node{17...64}.example.com/mnt/export{1...64}

  5. Start openstor server with the native management listener on a separate port.
     {{.Prompt}} {{.HelpName}} --address ":9000" --console-address ":9001" /home/shared

  6. Same as above, with a dedicated TLS keypair for the management listener.
     {{.Prompt}} {{.HelpName}} --address ":9000" --console-address ":9001" \
            --certs-dir /etc/openstor/certs/s3 \
            --console-certs-dir /etc/openstor/certs/console /home/shared
`,
	}
}

func serverCmdArgs(ctx *cli.Command) []string {
	if !server.ServerArgsFromEnv() {
		if ctx.Args().Len() == 0 || ctx.Args().First() == "help" {
			cli.ShowCommandHelpAndExit(context.Background(), ctx.Root(), ctx.Name, 1)
		}
	}
	return server.ResolveServerArgs(ctx.Args().Slice())
}

func buildServerConfig(ctx *cli.Command) (server.Config, error) {
	cfg := server.Config{
		Args:          serverCmdArgs(ctx),
		GOPATH:        GOPATH,
		GOROOT:        GOROOT,
		Version:       Version,
		ReleaseTag:    ReleaseTag,
		CommitID:      CommitID,
		ShortCommitID: ShortCommitID,
	}
	cfg.JSON = ctx.IsSet("json") || cliParentIsSet(ctx, "json")
	cfg.Quiet = ctx.IsSet("quiet") || cliParentIsSet(ctx, "quiet")
	cfg.Anonymous = ctx.IsSet("anonymous") || cliParentIsSet(ctx, "anonymous")

	cfg.Addr = cliParentString(ctx, "address")
	if cfg.Addr == "" || cfg.Addr == ":"+server.GlobalOpenStorDefaultPort {
		cfg.Addr = ctx.String("address")
	}
	cfg.ConsoleAddr = cliParentString(ctx, "console-address")
	if cfg.ConsoleAddr == "" {
		cfg.ConsoleAddr = ctx.String("console-address")
	}
	cfg.ConsoleCertsDir = cliParentString(ctx, "console-certs-dir")
	if cfg.ConsoleCertsDir == "" {
		cfg.ConsoleCertsDir = ctx.String("console-certs-dir")
	}

	cfg.StrictS3Compat = true
	if ctx.IsSet("no-compat") || cliParentIsSet(ctx, "no-compat") {
		cfg.StrictS3Compat = false
	}

	var configSet, certsSet bool
	var err error
	cfg.ConfigDir, configSet, err = resolveConfigDir(ctx, "config-dir", server.DefaultConfigDir().Get)
	if err != nil {
		return cfg, err
	}
	cfg.CertsDir, certsSet, err = resolveConfigDir(ctx, "certs-dir", server.DefaultCertsDir().Get)
	if err != nil {
		return cfg, err
	}
	if !configSet {
		cfg.ConfigDir = ""
	}
	if !certsSet {
		cfg.CertsDir = ""
		if configSet {
			cfg.CertsDir = filepath.Join(cfg.ConfigDir, "certs")
		}
	}
	if dir := strings.TrimSpace(cfg.ConsoleCertsDir); dir != "" {
		abs, err := filepath.Abs(dir)
		if err != nil {
			return cfg, err
		}
		cfg.ConsoleCertsDir = abs
	}
	return cfg, nil
}

func serverMain(ctx context.Context, command *cli.Command) error {
	server.RunSupervisor()
	cfg, err := buildServerConfig(command)
	if err != nil {
		return err
	}
	app, err := server.New(ctx, cfg)
	if err != nil {
		return err
	}
	return app.Run(ctx)
}
