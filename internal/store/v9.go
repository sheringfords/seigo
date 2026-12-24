package store

import (
	"encoding/json"
	"fmt"
)

// Migration v9: memory rollback is confined to one tenant.
//
//   - memory_entries.tenant_id: the entry's tenant ("" is the default
//     tenant), copied from meta_json, which stays the source of truth.
//   - memory_fences.tenant_id: the tenant whose entries the fence covers.
//     Fences written before v9 recorded no tenant; they get
//     anyTenantFence and keep refusing the writes they refused before.
//
// A rollback quarantines only rows of its own tenant, so session and
// transaction IDs that two tenants both used before IDs were tenant-scoped
// can never carry a rollback from one to the other.

const (
	anyTenantFence = "*"
	// unreadableTenant marks an entry whose metadata names no readable
	// tenant. No rollback matches it.
	unreadableTenant = "?"
)

// V9SQLiteMigrationsSQL returns the SQLite statements of migration v9.
func V9SQLiteMigrationsSQL() []string {
	return []string{
		`ALTER TABLE memory_entries ADD COLUMN tenant_id TEXT NOT NULL DEFAULT ''`,
		`UPDATE memory_entries SET tenant_id = CASE WHEN json_valid(meta_json)
			THEN COALESCE(NULLIF(json_extract(meta_json, '$.tenant'), 'default'), '')
			ELSE '?' END
		 WHERE tenant_id = '' AND meta_json <> ''`,
		`ALTER TABLE memory_fences ADD COLUMN tenant_id TEXT NOT NULL DEFAULT '*'`,
	}
}

// V9PostgresMigrationsSQL returns the PostgreSQL statements of migration v9.
// Versions before v11 ran them on every open, so the backfill touches only rows
// that name a tenant and do not carry it yet. PostgreSQL cannot process JSON that holds
// an escaped NUL; such a row is marked unreadable.
func V9PostgresMigrationsSQL() []string {
	return []string{
		`ALTER TABLE memory_entries ADD COLUMN IF NOT EXISTS tenant_id TEXT NOT NULL DEFAULT ''`,
		`UPDATE memory_entries SET tenant_id = CASE WHEN position('\u0000' in meta_json) > 0 THEN '?'
			ELSE COALESCE(NULLIF(meta_json::json->>'tenant', 'default'), '') END
		 WHERE tenant_id = '' AND meta_json LIKE '{"tenant":%'`,
		`ALTER TABLE memory_fences ADD COLUMN IF NOT EXISTS tenant_id TEXT NOT NULL DEFAULT '*'`,
	}
}

func normalizeMemoryTenant(tenant string) string {
	if tenant == "default" {
		return ""
	}
	return tenant
}

// memoryTenant reads the tenant of an entry from its metadata.
func memoryTenant(metaJSON string) string {
	if metaJSON == "" {
		return ""
	}
	var m struct {
		Tenant string `json:"tenant"`
	}
	if json.Unmarshal([]byte(metaJSON), &m) != nil {
		return unreadableTenant
	}
	return normalizeMemoryTenant(m.Tenant)
}

// memoryFenceID quotes every part, so two fences never share an ID.
func memoryFenceID(kind string, parts ...string) string {
	return fmt.Sprintf("v9:%s:%q", kind, parts)
}
