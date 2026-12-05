// Package web embeds the pages needed for browser-based authentication.
package web

import "embed"

//go:embed login.html complete.html passkeys.html ceremony.js
var Assets embed.FS
