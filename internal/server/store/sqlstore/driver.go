//go:build !nosqlite

package sqlstore

import _ "modernc.org/sqlite" // registers the "sqlite" driver

const driverName = "sqlite"
