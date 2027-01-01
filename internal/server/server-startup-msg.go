/*
 * MinIO Cloud Storage, (C) 2016, 2017, 2018 MinIO, Inc.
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

package server

import (
	"crypto/x509"
	"fmt"
	"net"
	"runtime"
	"strings"

	"github.com/openstor/openstor-sdk/v8/pkg/admin"
	"github.com/openstor/openstor/internal/config"
	"github.com/openstor/openstor/internal/storage/types"
	color "github.com/openstor/openstor/pkg/color"
	xnet "github.com/openstor/openstor/pkg/net"
)

// Documentation links, these are part of message printing code.
const (
	cliQuickStartGuide = "https://github.com/openstor/openstor-cli#readme"
	goQuickStartGuide  = "https://github.com/openstor/openstor-sdk#readme"
)

// generates format string depending on the string length and padding.
func getFormatStr(strLen int, padding int) string {
	formatStr := fmt.Sprintf("%ds", strLen+padding)
	return "%" + formatStr
}

func (rt *App) mustGetStorageInfo(objAPI types.ObjectLayer) types.StorageInfo {
	storageInfo, _ := objAPI.StorageInfo(rt.ctx)
	return storageInfo
}

// Prints the formatted startup message.
func (rt *App) printStartupMessage(apiEndpoints []string, err error) {
	if err != nil {
		rt.logStartupMessage(color.RedBold("Server startup failed with '%v'", err))
		rt.logStartupMessage(color.RedBold("Not all features may be available on this server"))
		rt.logStartupMessage(color.RedBold("Please use 'openstor-cli admin' commands to further investigate this issue"))
	}

	strippedAPIEndpoints := rt.stripStandardPorts(apiEndpoints)
	// Object layer is initialized then print StorageInfo.
	objAPI := rt.newObjectLayerFn()
	if objAPI != nil {
		rt.printStorageInfo(rt.mustGetStorageInfo(objAPI))
	}

	// Prints credential, region and API access.
	rt.printServerCommonMsg(strippedAPIEndpoints)

	// Prints `mc` cli configuration message chooses
	// first endpoint as default.
	rt.printCLIAccessMsg(strippedAPIEndpoints[0], "myopenstor")

	// Prints documentation message.
	rt.printObjectAPIMsg()

	// SSL is configured reads certification chain, prints
	// authority and expiry.
	if color.IsTerminal() && !rt.cli.Anonymous {
		if rt.isTLS {
			rt.printCertificateMsg(rt.publicCerts)
		}
		if rt.consoleIsTLS && len(rt.consolePublicCerts) > 0 {
			rt.printConsoleCertificateMsg(rt.consolePublicCerts)
		}
	}
}

// Returns true if input is not IPv4, false if it is.
func isNotIPv4(host string) bool {
	h, _, err := net.SplitHostPort(host)
	if err != nil {
		h = host
	}
	ip := net.ParseIP(h)
	ok := ip.To4() != nil // This is always true of IP is IPv4

	// Returns true if input is not IPv4.
	return !ok
}

// strip api endpoints list with standard ports such as
// port "80" and "443" before displaying on the startup
// banner.  Returns a new list of API endpoints.
func (rt *App) stripStandardPorts(apiEndpoints []string) (newAPIEndpoints []string) {
	newAPIEndpoints = make([]string, len(apiEndpoints))
	// Check all API endpoints for standard ports and strip them.
	for i, apiEndpoint := range apiEndpoints {
		u, err := xnet.ParseHTTPURL(apiEndpoint)
		if err != nil {
			continue
		}
		if rt.openStorHost == "" && isNotIPv4(u.Host) {
			// Skip all non-IPv4 endpoints when we bind to all interfaces.
			continue
		}
		newAPIEndpoints[i] = u.String()
	}
	return newAPIEndpoints
}

// Prints common server startup message. Prints credential, region and API access.
func (rt *App) printServerCommonMsg(apiEndpoints []string) {
	// Get saved credentials.
	cred := rt.activeCred

	// Get saved region.
	region := rt.serverRegion

	apiEndpointStr := strings.Join(apiEndpoints, "  ")

	// Colorize the message and print.
	rt.logStartupMessage(color.Blue("Endpoint: ") + color.Bold(fmt.Sprintf("%s ", apiEndpointStr)))
	if color.IsTerminal() && !rt.cli.Anonymous {
		rt.logStartupMessage(color.Blue("RootUser: ") + color.Bold(fmt.Sprintf("%s ", cred.AccessKey)))
		rt.logStartupMessage(color.Blue("RootPass: ") + color.Bold("<hidden; set via OPENSTOR_ROOT_PASSWORD or your configured credential>"))
		if region != "" {
			rt.logStartupMessage(color.Blue("Region: ") + color.Bold(fmt.Sprintf(getFormatStr(len(region), 2), region)))
		}
	}
	rt.printEventNotifiers()

	if rt.consoleEndpoint != "" {
		rt.logStartupMessage(color.Blue("Console: ") + color.Bold(rt.consoleEndpoint))
	}
}

// Prints bucket notification configurations.
func (rt *App) printEventNotifiers() {
	if rt.notify == nil {
		return
	}

	arns := rt.notify.GetARNList(true)
	if len(arns) == 0 {
		return
	}

	arnMsg := color.Blue("SQS ARNs: ")
	for _, arn := range arns {
		arnMsg += color.Bold(fmt.Sprintf("%s ", arn))
	}

	rt.logStartupMessage(arnMsg)
}

// Prints startup message for command line access. Prints link to our documentation
// and custom platform specific message.
func (rt *App) printCLIAccessMsg(endPoint string, alias string) {
	// Get saved credentials.
	cred := rt.activeCred

	if color.IsTerminal() && !rt.cli.Anonymous {
		rt.logStartupMessage(color.Blue("\nCommand-line Access: ") + cliQuickStartGuide)
		command := "openstor-cli"
		if runtime.GOOS == globalWindowsOSName {
			command = "openstor-cli.exe"
		}
		var message string
		if rt.consoleEndpoint != "" {
			message = fmt.Sprintf("$ %s alias set %s %s %s <secret> --admin-url %s", command, alias,
				endPoint, cred.AccessKey, rt.consoleEndpoint)
		} else {
			message = fmt.Sprintf("$ %s alias set %s %s %s <secret>", command, alias,
				endPoint, cred.AccessKey)
		}
		rt.logStartupMessage(fmt.Sprintf(getFormatStr(len(message), 3), message))
	}
}

// Prints startup message for Object API access, prints link to our SDK documentation.
func (rt *App) printObjectAPIMsg() {
	rt.logStartupMessage(color.Blue("\nObject API (Amazon S3 compatible):"))
	rt.logStartupMessage(color.Blue("   Go OpenStor SDK: ") + goQuickStartGuide)
}

// Get formatted disk/storage info message.
func getStorageInfoMsg(storageInfo types.StorageInfo) string {
	var msg string
	var mcMessage string
	onlineDisks, offlineDisks := types.GetOnlineOfflineDisksStats(storageInfo.Disks)
	if storageInfo.Backend.Type == admin.Erasure {
		if offlineDisks.Sum() > 0 {
			mcMessage = "Use `openstor-cli admin info` to look for latest server/disk info\n"
		}

		diskInfo := fmt.Sprintf(" %d Online, %d Offline. ", onlineDisks.Sum(), offlineDisks.Sum())
		msg += color.Blue("Status:") + fmt.Sprintf(getFormatStr(len(diskInfo), 8), diskInfo)
		if len(mcMessage) > 0 {
			msg = fmt.Sprintf("%s %s", mcMessage, msg)
		}
	}
	return msg
}

// Prints startup message of storage capacity and erasure information.
func (rt *App) printStorageInfo(storageInfo types.StorageInfo) {
	if msg := getStorageInfoMsg(storageInfo); msg != "" {
		if rt.cli.Quiet {
			rt.logger.Info(msg)
		}
		rt.logStartupMessage(msg)
	}
}

// Prints the certificate expiry message.
func (rt *App) printCertificateMsg(certs []*x509.Certificate) {
	for _, cert := range certs {
		rt.logStartupMessage(config.CertificateText(cert))
	}
}

// printConsoleCertificateMsg renders the dedicated admin listener's
// certificate(s) under a clear heading so operators can tell them apart from
// the S3 listener's certificate chain.
func (rt *App) printConsoleCertificateMsg(certs []*x509.Certificate) {
	if len(certs) == 0 {
		return
	}
	rt.logStartupMessage(color.Blue("%s", "Console TLS certificates:"))
	for _, cert := range certs {
		rt.logStartupMessage(config.CertificateText(cert))
	}
}
