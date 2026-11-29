//go:build nosqlite

package sqlstore

// Built with -tags nosqlite: no driver is linked, so Open fails at runtime.
// Used only to compile and test the rest of the code without fetching the
// SQLite module.
const driverName = "sqlite-not-linked"
