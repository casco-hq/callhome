package site

import "embed"

// FS embeds the static callhome.dev landing site, documentation, /llms.txt, and /skill.md.
//
//go:embed index.html docs.html llms.txt skill.md styles.css base.css controls.css patchbay.css sections.css app.js trace-view.js theme.js og-image.png
var FS embed.FS
