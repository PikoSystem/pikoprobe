// SPDX-License-Identifier: AGPL-3.0-only

// Package web embeds the controller's HTML templates and static files.
package web

import "embed"

// FS holds templates/ and static/.
//
//go:embed templates static
var FS embed.FS
