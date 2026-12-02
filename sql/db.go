package sql

import "embed"

//go:embed migrations/mysql/*.sql
var MySQLMigrationsFS embed.FS
