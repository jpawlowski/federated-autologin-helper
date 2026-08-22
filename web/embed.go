// Package web holds the administration interface's templates and static assets.
//
// They live in their own package because go:embed cannot reach outside the directory of
// the package that declares it, and keeping them at the repository root is where anyone
// looking for a template would think to look.
package web

import "embed"

// Templates holds the HTML templates.
//
//go:embed templates/*.html
var Templates embed.FS

// Static holds the stylesheet and the vendored front-end libraries. They are served as
// files rather than inlined, which is what allows the content security policy to use
// script-src 'self' with no unsafe-inline.
//
//go:embed static
var Static embed.FS
