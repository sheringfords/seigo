package shadow

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// isolation_mode managed_postgres is for a server whose operator is no
// superuser and cannot close every database of the cluster to PUBLIC, such as
// Amazon RDS and Azure Database for PostgreSQL. PostgreSQL then lets the login of
// a copy connect to those databases. What must hold instead:
//
//   - The login cannot connect to production, nor to another copy.
//   - It is a member of no role.
//   - In every other database that it can open, it can use no table, view,
//     sequence, SECURITY DEFINER routine, large object or foreign server, except
//     those of extensions. Seigo connects as the login and looks.

// openTo lists the databases, other than its own, that the login of a copy may
// connect to.
func (d pgDB) openTo(ctx context.Context, role string) ([]string, error) {
	c, err := d.production(ctx)
	if err != nil {
		return nil, err
	}
	defer c.close()
	open, err := c.reachable(ctx, role)
	return slices.DeleteFunc(open, func(db string) bool { return db == role }), err
}

// closedEnough refuses a new login that could do more than isolation_mode
// managed_postgres accepts. open are the databases that it can connect to.
func (d pgDB) closedEnough(ctx context.Context, c *dbConn, role, password string, open []string) error {
	for _, db := range open {
		if db == d.cfg.Database || strings.HasPrefix(db, "seigo_") {
			return fmt.Errorf("shadow: a new role can connect to %s, which isolation_mode managed_postgres does not accept either; run REVOKE CONNECT ON DATABASE %s FROM PUBLIC and grant CONNECT to the roles that need it", db, ident(db))
		}
	}
	member, err := c.strings(ctx, "SELECT g.rolname::text FROM pg_auth_members m JOIN pg_roles r ON r.oid=m.member JOIN pg_roles g ON g.oid=m.roleid WHERE r.rolname=$1", role)
	if err != nil {
		return err
	}
	if len(member) > 0 {
		return fmt.Errorf("shadow: the server made the new role a member of %s, so a copy's login would have its rights", member[0])
	}
	for _, db := range open {
		found, err := d.usable(ctx, db, role, password)
		if err != nil {
			return err
		}
		if len(found) > 0 {
			return fmt.Errorf("shadow: the login of a copy can connect to the database %s and use %s there; take that right from PUBLIC, or run REVOKE CONNECT ON DATABASE %s FROM PUBLIC", db, found[0], ident(db))
		}
	}
	return nil
}

// pgUsable does not ask for USAGE on the schema. That right is needed to look up
// a name, and there are ways without one: a public operator, cast, aggregate or
// type calls its function, a SQL-standard function body has its tables by OID,
// and nextval takes an OID. The login belongs to no role and owns nothing there,
// so a large object is open to it through PUBLIC, or if nobody checks.
const pgUsable = `SELECT 'the relation '||c.oid::regclass FROM pg_class c WHERE CASE
		WHEN c.relkind IN ('r','p','v','m','f') THEN has_table_privilege(c.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE') OR has_any_column_privilege(c.oid,'SELECT,INSERT,UPDATE')
		WHEN c.relkind='S' THEN has_sequence_privilege(c.oid,'USAGE,SELECT,UPDATE') END AND %s
	UNION ALL SELECT 'the SECURITY DEFINER routine '||p.oid::regprocedure FROM pg_proc p WHERE p.prosecdef AND has_function_privilege(p.oid,'EXECUTE') AND %s
	UNION ALL SELECT 'the large object '||l.oid FROM pg_largeobject_metadata l
		WHERE current_setting('lo_compat_privileges')::bool OR EXISTS (SELECT 1 FROM aclexplode(l.lomacl) a WHERE a.grantee=0)
	UNION ALL SELECT 'the foreign server '||s.srvname FROM pg_foreign_server s WHERE has_server_privilege(s.oid,'USAGE')
	ORDER BY 1`

// usable connects to another database as a new login, and lists what it could
// use there. A database that cannot be looked into is not taken for a closed one.
func (d pgDB) usable(ctx context.Context, db, role, password string) ([]string, error) {
	c, err := openConn(ctx, "postgres", d.address(role, password, db))
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("shadow: the database %s is open to PUBLIC, but Seigo cannot look into it, so what a copy's login could use there is unknown; run REVOKE CONNECT ON DATABASE %s FROM PUBLIC", db, ident(db))
	}
	defer c.close()
	own := func(catalog, oid, schema string) string {
		return pgUserSchema(schema) + " AND NOT EXISTS (SELECT 1 FROM pg_depend e WHERE e.classid='" + catalog + "'::regclass AND e.objid=" + oid + " AND e.deptype='e')"
	}
	found, err := c.strings(ctx, fmt.Sprintf(pgUsable, own("pg_class", "c.oid", "c.relnamespace"), own("pg_proc", "p.oid", "p.pronamespace")))
	if err != nil {
		return nil, errors.New("shadow: cannot read what a copy's login could use in the database " + db)
	}
	return found, nil
}
