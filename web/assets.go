// Package web embeds the pages for sign-in, signing and the check of a letter.
package web

import "embed"

//go:embed login.html complete.html passkeys.html passkeys.css ceremony.js register.html register.js verify.html verify.js
var Assets embed.FS
