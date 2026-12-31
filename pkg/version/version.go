package version

// Version is the platform version. It is overridden at build time via -ldflags.
var Version = "0.5.0"

// Product is the human-readable product name.
const Product = "Praesul"

// Tagline is the one-line product positioning.
const Tagline = "Preflight before launch. Runtime in production."
