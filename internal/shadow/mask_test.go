package shadow

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/config"
)

var testMaskKey = maskKey{1, 2, 3}

// quirky needs quotes in SQL, and would end a statement without them.
const quirky = `odd "t"; DROP TABLE people; --`

func masks(pairs ...string) map[string]config.MaskTransform {
	out := map[string]config.MaskTransform{}
	for i := 0; i < len(pairs); i += 2 {
		kind, value, _ := strings.Cut(pairs[i+1], "=")
		out[pairs[i]] = config.MaskTransform{Kind: kind, Value: value}
	}
	return out
}

func maskDB(driver string, pairs ...string) *config.ShadowDatabase {
	return &config.ShadowDatabase{Driver: driver, Masking: &config.ShadowMasking{KeyEnv: "MASK_KEY", Transforms: masks(pairs...)}}
}

func joined(t *testing.T, c *dbConn, q string) string {
	t.Helper()
	s, err := c.strings(context.Background(), q)
	if err != nil {
		t.Fatalf("%s: %v", q, err)
	}
	return strings.Join(s, ",")
}

func execAll(t *testing.T, c *dbConn, qs ...string) {
	t.Helper()
	for _, q := range qs {
		if err := c.exec(context.Background(), q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
}

func liteCopy(t *testing.T, qs ...string) *dbConn {
	t.Helper()
	file := filepath.Join(t.TempDir(), "copy.db")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := openConn(t.Context(), "sqlite", file)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.close)
	execAll(t, c, qs...)
	return c
}

var litePeople = []string{
	`CREATE TABLE people (id INTEGER PRIMARY KEY, email TEXT UNIQUE, ssn TEXT NOT NULL, phone TEXT, note TEXT, plan TEXT, size INT GENERATED ALWAYS AS (length(email)))`,
	`CREATE TABLE audit (what TEXT)`,
	`CREATE TRIGGER people_audit AFTER UPDATE ON people BEGIN INSERT INTO audit VALUES (old.email); END`,
	`INSERT INTO people (id, email, ssn, phone, note, plan) VALUES (1,'ada@corp.test','111','555','likes tea','gold'),(2,NULL,'222',NULL,NULL,'free')`,
	`CREATE TABLE "odd ""t""; DROP TABLE people; --" ("a ""b"" = 1" TEXT, email TEXT)`,
	`INSERT INTO "odd ""t""; DROP TABLE people; --" VALUES ('secret','ada@corp.test')`,
}

func TestMaskSQLite(t *testing.T) {
	c := liteCopy(t, litePeople...)
	before := joined(t, c, `SELECT type||name||coalesce(sql,'') FROM sqlite_schema ORDER BY name`)
	cfg := maskDB("sqlite", "people.email", "email", "people.ssn", "hash", "people.phone", "null", "people.note", "redact", "people.plan", "constant=it's",
		quirky+`.a "b" = 1`, "redact", quirky+".email", "email")
	done, err := c.mask(t.Context(), cfg, testMaskKey)
	if err != nil {
		t.Fatal(err)
	}
	mail := "user-" + testMaskKey.hash("ada@corp.test")[:24] + "@example.invalid"
	if got, want := joined(t, c, `SELECT concat_ws('|',id,coalesce(email,'-'),ssn,coalesce(phone,'-'),coalesce(note,'-'),plan,coalesce(size,'-')) FROM people ORDER BY id`),
		"1|"+mail+"|"+testMaskKey.hash("111")+"|-|REDACTED|it's|45,2|-|"+testMaskKey.hash("222")+"|-|-|it's|-"; got != want {
		t.Errorf("people:\n got %s\nwant %s", got, want)
	}
	if got := joined(t, c, `SELECT "a ""b"" = 1"||'|'||email FROM "odd ""t""; DROP TABLE people; --"`); got != "REDACTED|"+mail { // the same address in both tables
		t.Errorf("quirky table: %s", got)
	}
	if got := joined(t, c, `SELECT what FROM audit`); got != "" {
		t.Errorf("a trigger copied %q", got)
	}
	if after := joined(t, c, `SELECT type||name||coalesce(sql,'') FROM sqlite_schema ORDER BY name`); after != before {
		t.Errorf("schema:\n%s\n%s", before, after)
	}
	if len(done) != 7 || !slices.Contains(done, MaskedColumn{Column: "people.ssn", Transform: "hash", Rows: 2}) {
		t.Errorf("record: %+v", done)
	}
}

// Each of these leaves the copy as it was, and gives an error.
func TestMaskFailsClosed(t *testing.T) {
	labeled := func(cfg *config.ShadowDatabase, all bool, tables ...string) *config.ShadowDatabase {
		cfg.Sensitive, cfg.SensitiveTables = all, tables
		return cfg
	}
	for name, x := range map[string]struct {
		cfg  *config.ShadowDatabase
		want string
	}{
		"missing table":            {maskDB("sqlite", "people.note", "redact", "persons.email", "null"), "no table persons"},
		"missing table to keep":    {maskDB("sqlite", "people.note", "redact", "persons.*", "keep"), "no table persons"},
		"missing column":           {maskDB("sqlite", "people.note", "redact", "people.mail", "null"), "people.mail"},
		"missing column to keep":   {maskDB("sqlite", "people.note", "redact", "people.mail", "keep"), "people.mail"},
		"generated column":         {maskDB("sqlite", "people.note", "redact", "people.size", "null"), "people.size"},
		"NOT NULL":                 {maskDB("sqlite", "people.note", "redact", "people.ssn", "null"), "masking failed"},
		"UNIQUE":                   {maskDB("sqlite", "people.note", "redact", "people.email", "constant=x", "people.ssn", "null"), "masking failed"},
		"sensitive database":       {labeled(maskDB("sqlite", "people.note", "redact", "people.email", "null"), true), "audit.what"},
		"sensitive table":          {labeled(maskDB("sqlite", "people.note", "redact"), false, "people"), "people.id, people.email, people.ssn, people.phone, people.plan"},
		"sensitive table, missing": {labeled(maskDB("sqlite", "people.note", "redact"), false, "persons"), "labeled sensitive"},
	} {
		t.Run(name, func(t *testing.T) {
			c := liteCopy(t, litePeople...)
			before, err := contentOf(c)
			if err != nil {
				t.Fatal(err)
			}
			done, err := c.mask(t.Context(), x.cfg, testMaskKey)
			if err == nil || done != nil || !strings.Contains(err.Error(), x.want) || strings.Contains(err.Error(), "corp.test") {
				t.Fatalf("%+v %v, want %q", done, err, x.want)
			}
			if after, err := contentOf(c); err != nil || after != before {
				t.Errorf("the copy was changed in part: %v", err)
			}
		})
	}
	c := liteCopy(t, litePeople...)
	cfg := labeled(maskDB("sqlite", "people.email", "email", "people.ssn", "hash", "people.phone", "keep", "people.note", "redact", "people.plan", "keep", "people.id", "keep"), false, "people")
	if _, err := c.mask(t.Context(), cfg, testMaskKey); err != nil {
		t.Errorf("a table that is covered: %v", err)
	}
	cfg = labeled(maskDB("sqlite", "people.email", "email", "people.*", "keep", "audit.*", "keep", quirky+".*", "keep"), true)
	if _, err := c.mask(t.Context(), cfg, testMaskKey); err != nil {
		t.Errorf("a database that is covered: %v", err)
	}
}

func contentOf(c *dbConn) (string, error) {
	ctx := context.Background()
	if err := c.begin(ctx); err != nil {
		return "", err
	}
	defer c.rollback()
	st, err := c.state(ctx, true)
	if err != nil {
		return "", err
	}
	return st.digest()
}

func TestMaskingKey(t *testing.T) {
	long := strings.Repeat("k", minMaskingKey)
	t.Setenv("MASK_KEY", long)
	a, err := readMaskKey("MASK_KEY")
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("MASK_KEY", long+"x")
	if b, err := readMaskKey("MASK_KEY"); err != nil || a.hash("v") == b.hash("v") || a.hash("v") != a.hash("v") {
		t.Errorf("the key does not decide: %v", err)
	}
	for _, bad := range []string{"", "CANARY-short"} {
		t.Setenv("MASK_KEY", bad)
		if _, err := readMaskKey("MASK_KEY"); err == nil || strings.Contains(err.Error(), "CANARY") {
			t.Errorf("key %q: %v", bad, err)
		}
	}
}

func TestWrongMasking(t *testing.T) {
	cfg := maskDB("sqlite", "people.email", "null")
	rules, err := maskingRules(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for name, x := range map[string]struct {
		s  Session
		ok bool
	}{
		"masked so":         {Session{Masking: &MaskingRecord{RulesDigest: rules}}, true},
		"not masked":        {Session{ID: "1", Branch: sessionBranch + "1"}, false},
		"masked in another": {Session{Masking: &MaskingRecord{RulesDigest: "x"}}, false},
		"with a push":       {Session{ID: "1", GitRemote: true, Branch: "mine"}, true}, // no copy was handed out
		"for a push":        {Session{ID: "1", GitRemote: true, Branch: sessionBranch + "1"}, false},
	} {
		if why, err := x.s.wrongMasking(cfg); err != nil || (why == "") != x.ok {
			t.Errorf("%s: %q %v", name, why, err)
		}
	}
	if why, _ := (&Session{}).wrongMasking(&config.ShadowDatabase{Driver: "sqlite"}); why != "" {
		t.Errorf("an app without masking: %s", why)
	}
}

// maskedCluster is a throwaway database that plays a copy, with everything that
// could keep an old value.
func maskedCluster(t *testing.T) cluster {
	t.Helper()
	root := openCluster(t)
	root.drops("DROP DATABASE IF EXISTS masktest WITH (FORCE)", "DROP ROLE IF EXISTS masktest_owner")
	root.run("CREATE ROLE masktest_owner LOGIN PASSWORD 'pw'", "CREATE DATABASE masktest OWNER masktest_owner", "REVOKE ALL ON DATABASE masktest FROM PUBLIC")
	c := root.connect(root.address("masktest_owner", "pw", "masktest"))
	c.run(`CREATE SCHEMA hr`,
		`CREATE TABLE hr.people (id int PRIMARY KEY, email varchar(60) UNIQUE, ref uuid, ssn text NOT NULL, phone text, note text, doc jsonb, age int, size int GENERATED ALWAYS AS (length(email)) STORED)`,
		`INSERT INTO hr.people SELECT g, 'ada'||g||'@corp.test', md5(g::text)::uuid, 'ssn-'||g%5, '555', 'likes tea', '{"a":"ada"}', 40 FROM generate_series(1,200) g`,
		`INSERT INTO hr.people (id, ssn) VALUES (999,'ssn-x')`,
		`CREATE TABLE audit (what text)`,
		`CREATE FUNCTION keep_old() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN INSERT INTO public.audit VALUES (OLD.email); RETURN NULL; END'`,
		`CREATE TRIGGER a_audit AFTER UPDATE ON hr.people FOR EACH ROW EXECUTE FUNCTION keep_old()`,
		`CREATE TRIGGER b_always AFTER UPDATE ON hr.people FOR EACH ROW EXECUTE FUNCTION keep_old()`, `ALTER TABLE hr.people ENABLE ALWAYS TRIGGER b_always`,
		`CREATE TRIGGER c_off AFTER UPDATE ON hr.people FOR EACH ROW EXECUTE FUNCTION keep_old()`, `ALTER TABLE hr.people DISABLE TRIGGER c_off`,
		`CREATE TRIGGER d_replica AFTER UPDATE ON hr.people FOR EACH ROW EXECUTE FUNCTION keep_old()`, `ALTER TABLE hr.people ENABLE REPLICA TRIGGER d_replica`,
		// The first one reads the second, through a view.
		`CREATE MATERIALIZED VIEW mails AS SELECT email FROM hr.people`, `CREATE MATERIALIZED VIEW inner_mails AS SELECT email FROM hr.people`,
		`CREATE VIEW between AS SELECT email FROM inner_mails`, `CREATE MATERIALIZED VIEW outer_mails AS SELECT email FROM between`,
		`CREATE MATERIALIZED VIEW never AS SELECT email FROM hr.people WITH NO DATA`,
		`CREATE TABLE visits (day int, email text) PARTITION BY RANGE (day)`, `CREATE TABLE visits_1 PARTITION OF visits FOR VALUES FROM (0) TO (10)`, `CREATE TABLE visits_2 PARTITION OF visits FOR VALUES FROM (10) TO (20)`,
		`CREATE TRIGGER v AFTER UPDATE ON visits FOR EACH ROW EXECUTE FUNCTION keep_old()`, `ALTER TABLE visits_1 DISABLE TRIGGER v`,
		`INSERT INTO visits VALUES (1,'ada1@corp.test'),(11,'ada1@corp.test')`,
		`CREATE TABLE "odd ""t""; DROP TABLE people; --" ("a ""b"" = 1" text)`, `INSERT INTO "odd ""t""; DROP TABLE people; --" VALUES ('secret')`,
		`ANALYZE`)
	return c
}

var pgPeople = []string{"hr.people.email", "email", "hr.people.ref", "hash", "hr.people.ssn", "hash", "hr.people.phone", "null", "hr.people.note", "redact",
	"hr.people.doc", `constant={"a": 1}`, "hr.people.age", "constant=7", "visits.email", "email", quirky + `.a "b" = 1`, "redact"}

func TestShadowMaskingPostgres(t *testing.T) {
	c := maskedCluster(t)
	statistics := `SELECT count(*)::text FROM pg_stats WHERE concat(most_common_vals::text, histogram_bounds::text) ~ 'corp.test|ssn-|likes tea'`
	if got := joined(t, c.dbConn, statistics); got == "0" {
		t.Fatal("the statistics of the test hold no old value")
	}
	done, err := c.mask(t.Context(), maskDB("postgres", pgPeople...), testMaskKey)
	if err != nil {
		t.Fatal(err)
	}
	// What SQL computes is what Go computes.
	h := testMaskKey.hash
	mail := "user-" + h("ada1@corp.test")[:24] + "@example.invalid"
	ref := h("c4ca4238-a0b9-2382-0dcc-509a6f75849b") // md5('1') as a uuid
	if got, want := joined(t, c.dbConn, `SELECT concat_ws('|',email,replace(ref::text,'-',''),ssn,coalesce(phone,'-'),note,doc::text,age,size) FROM hr.people WHERE id=1`),
		strings.Join([]string{mail, ref, h("ssn-1"), "-", "REDACTED", `{"a": 1}`, "7", "45"}, "|"); got != want {
		t.Errorf("row:\n got %s\nwant %s", got, want)
	}
	if got := joined(t, c.dbConn, `SELECT (email IS NULL AND note IS NULL AND age IS NULL)::text FROM hr.people WHERE id=999`); got != "true" {
		t.Error("a NULL became a value")
	}
	if got := joined(t, c.dbConn, `SELECT DISTINCT email FROM visits UNION ALL SELECT * FROM "odd ""t""; DROP TABLE people; --"`); got != mail+",REDACTED" {
		t.Errorf("other tables: %s", got)
	}
	for _, q := range []string{`SELECT coalesce(email,'') FROM hr.people`, `SELECT coalesce(email,'') FROM mails`, `SELECT coalesce(email,'') FROM inner_mails`, `SELECT coalesce(email,'') FROM outer_mails`, `SELECT what FROM audit`} {
		if got := joined(t, c.dbConn, q); strings.Contains(got, "corp.test") {
			t.Errorf("%s still has an old value", q)
		}
	}
	if got := joined(t, c.dbConn, `SELECT count(*)::text FROM outer_mails UNION ALL SELECT relispopulated::text FROM pg_class WHERE relname='never'`); got != "201,false" {
		t.Errorf("materialized views: %s", got)
	}
	if got := joined(t, c.dbConn, statistics); got != "0" {
		t.Errorf("%s columns have old values in their statistics", got)
	}
	if got := joined(t, c.dbConn, `SELECT tgrelid::regclass||' '||tgname||' '||tgenabled::text FROM pg_trigger WHERE tgfoid='keep_old'::regproc ORDER BY 1`); got !=
		"hr.people a_audit O,hr.people b_always A,hr.people c_off D,hr.people d_replica R,visits v O,visits_1 v D,visits_2 v O" {
		t.Errorf("triggers: %s", got)
	}
	if len(done) != 9 || done[0].Rows != 201 {
		t.Errorf("record: %+v", done)
	}
}

// ANALYZE keeps the statistics of what has no row, no data or the target 0. From
// PostgreSQL 18 on they are cleared, and before such a copy is refused.
func TestShadowMaskingStatisticsPostgres(t *testing.T) {
	const statistics = `SELECT count(*) FROM (
		SELECT concat(most_common_vals::text,histogram_bounds::text) v FROM pg_stats
		UNION ALL SELECT most_common_vals::text FROM pg_stats_ext UNION ALL SELECT most_common_vals::text FROM pg_stats_ext_exprs) x WHERE v ~ 'corp.test|stale-'`
	const all, none, clearable = "all", "none", "clearable"
	const fill = ` SELECT 'stale-'||g%3 FROM generate_series(1,30) g`
	for name, x := range map[string]struct {
		do     []string
		mask   []string
		accept string // when there is a copy: clearable needs pg_clear_attribute_stats
		stale  string // what the refusal names
	}{
		"a view that masking empties": {[]string{`CREATE MATERIALIZED VIEW v AS SELECT email FROM hr.people WHERE email LIKE '%corp.test'`, `ANALYZE`},
			[]string{"hr.people.email", "email"}, clearable, "public.v"},
		"a view that lost its data": {[]string{`CREATE MATERIALIZED VIEW v AS SELECT email FROM hr.people`, `ANALYZE`, `REFRESH MATERIALIZED VIEW v WITH NO DATA`},
			[]string{"hr.people.email", "email"}, clearable, "public.v"},
		"an emptied table": {[]string{`CREATE TABLE gone (a text)`, `INSERT INTO gone` + fill, `ANALYZE`, `DELETE FROM gone`},
			[]string{"gone.a", "redact"}, clearable, "public.gone"},
		"a generated column": {[]string{`CREATE TABLE gone (a text, b text GENERATED ALWAYS AS (lower(a)) STORED)`, `ALTER TABLE gone ALTER a SET STATISTICS 0`, `INSERT INTO gone` + fill, `ANALYZE`, `ALTER TABLE gone ALTER b SET STATISTICS 0`},
			[]string{"gone.a", "redact"}, clearable, "public.gone"},
		"an emptied partition": {[]string{`INSERT INTO visits SELECT 11, 'stale-'||g%3 FROM generate_series(1,30) g`, `ANALYZE`, `DELETE FROM visits_2`},
			[]string{"visits.email", "email"}, clearable, "public.visits_2"},
		"the parent of an emptied partition": {[]string{`INSERT INTO visits SELECT 11, 'stale-'||g%3 FROM generate_series(1,30) g`, `ANALYZE`, `DELETE FROM visits`},
			[]string{"visits_2.email", "email"}, clearable, "public.visits, public.visits_2"},
		"the target 0": {[]string{`ALTER TABLE hr.people ALTER email SET STATISTICS 0`},
			[]string{"hr.people.email", "email"}, clearable, "hr.people"},
		"an index without a row": {[]string{`CREATE INDEX low ON hr.people (lower(email)) WHERE email LIKE '%corp.test'`, `ANALYZE`},
			[]string{"hr.people.email", "email"}, clearable, "hr.low"},
		"a parent without children": {[]string{`CREATE TABLE par (a text)`, `CREATE TABLE kid () INHERITS (par)`, `INSERT INTO par` + fill, `INSERT INTO kid` + fill, `ANALYZE`, `ALTER TABLE kid NO INHERIT par`},
			[]string{"par.a", "redact", "kid.a", "redact"}, clearable, "public.par"},
		"an empty parent of a full child": {[]string{`CREATE TABLE par (a text)`, `CREATE TABLE kid () INHERITS (par)`, `INSERT INTO kid` + fill, `ANALYZE`},
			[]string{"par.a", "redact"}, all, ""},
		"extended statistics": {[]string{`CREATE STATISTICS combo (mcv) ON phone, ssn FROM hr.people`, `ANALYZE`},
			[]string{"hr.people.ssn", "hash"}, all, ""},
		"extended statistics of an emptied table": {[]string{`CREATE TABLE gone (a text, b text)`, `CREATE STATISTICS combo (mcv) ON a, b FROM gone`, `INSERT INTO gone` + fill, `ANALYZE`, `DELETE FROM gone`},
			[]string{"gone.a", "redact"}, none, "public.gone"},
		"extended statistics of an expression": {[]string{`CREATE TABLE gone (a text)`, `CREATE STATISTICS combo ON (lower(a)) FROM gone`, `INSERT INTO gone` + fill, `ANALYZE`, `DELETE FROM gone`},
			[]string{"gone.a", "redact"}, none, "public.gone"},
		"extended statistics of a column with the target 0": {[]string{`CREATE TABLE gone (a text, b text)`, `CREATE STATISTICS combo (mcv) ON a, b FROM gone`, `INSERT INTO gone` + fill, `ANALYZE`, `ALTER TABLE gone ALTER a SET STATISTICS 0`},
			[]string{"gone.a", "redact"}, none, "public.gone"},
		"hidden by row security": {[]string{`INSERT INTO visits SELECT 11, 'stale-'||g%3 FROM generate_series(1,30) g`, `ANALYZE`, `DELETE FROM visits_2`, `ALTER TABLE visits_2 ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY`},
			[]string{"visits.email", "email"}, none, "public.visits_2"},
		"a table that is not masked": {[]string{`CREATE TABLE other (a text)`, `INSERT INTO other SELECT 'other' FROM generate_series(1,30)`, `ANALYZE`, `DELETE FROM other`},
			[]string{"hr.people.email", "email"}, all, ""},
	} {
		try := func(t *testing.T, clears bool) {
			c := maskedCluster(t)
			if clear := "pg_catalog.pg_clear_attribute_stats"; c.text("SELECT to_regproc('"+clear+"') IS NOT NULL") == "true" {
				if !clears { // as before version 18
					root := c.connect(c.address("", "", "masktest"))
					root.run("REVOKE EXECUTE ON FUNCTION " + clear + " FROM PUBLIC")
				}
			} else if clears {
				t.Skip("needs PostgreSQL 18")
			}
			c.run(x.do...)
			if c.text(statistics) == "0" {
				t.Fatal("the statistics of the test hold no old value")
			}
			mask := slices.Clone(x.mask)
			for i := 0; i < len(pgPeople); i += 2 { // so that nothing else holds an old value
				if !slices.Contains(mask, pgPeople[i]) && !(pgPeople[i] == "visits.email" && mask[0] == "visits_2.email") {
					mask = append(mask, pgPeople[i], pgPeople[i+1])
				}
			}
			done, err := c.mask(t.Context(), maskDB("postgres", mask...), testMaskKey)
			if x.accept == all || x.accept == clearable && clears {
				if err != nil {
					t.Fatal(err)
				}
				if got := c.text(statistics); got != "0" {
					t.Errorf("%s statistics hold old values", got)
				}
				return
			}
			if err == nil || done != nil || !strings.Contains(err.Error(), "the statistics of "+x.stale+", which") {
				t.Errorf("%+v %v, want %s", done, err, x.stale)
			}
		}
		t.Run(name, func(t *testing.T) { try(t, false) })
		t.Run(name+", cleared", func(t *testing.T) { try(t, true) })
	}
}

func TestShadowMaskingFailsClosedPostgres(t *testing.T) {
	c := maskedCluster(t)
	sensitive := func(cfg *config.ShadowDatabase) *config.ShadowDatabase { cfg.Sensitive = true; return cfg }
	all := append(slices.Clone(pgPeople), "hr.people.id", "keep", "audit.*", "keep", "visits.*", "keep")
	for name, x := range map[string]struct {
		cfg      *config.ShadowDatabase
		do, undo string
		want     string
	}{
		"missing column": {cfg: maskDB("postgres", "hr.people.note", "redact", "hr.people.mail", "null"), want: "hr.people.mail"},
		"wrong schema":   {cfg: maskDB("postgres", "people.note", "redact"), want: "no table public.people"},
		"NOT NULL":       {cfg: maskDB("postgres", "hr.people.note", "redact", "hr.people.ssn", "null"), want: "23502"},
		"UNIQUE":         {cfg: maskDB("postgres", "hr.people.email", "constant=x"), want: "people_email_key"},
		"wrong type":     {cfg: maskDB("postgres", "hr.people.age", "redact"), want: "22P02"},
		"too long":       {cfg: maskDB("postgres", "hr.people.email", "constant="+strings.Repeat("x", 61)), want: "masking failed"},
		"hidden rows":    {cfg: maskDB("postgres", "hr.people.note", "redact"), do: "ALTER TABLE hr.people ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY", undo: "ALTER TABLE hr.people DISABLE ROW LEVEL SECURITY, NO FORCE ROW LEVEL SECURITY", want: "42501"},
		"rule":           {cfg: maskDB("postgres", "hr.people.note", "redact"), do: "CREATE RULE log AS ON UPDATE TO hr.people DO ALSO INSERT INTO audit VALUES (OLD.email)", undo: "DROP RULE log ON hr.people", want: "the rule log"},
		"not covered":    {cfg: sensitive(maskDB("postgres", pgPeople...)), want: "public.audit.what"},
		"large object":   {cfg: sensitive(maskDB("postgres", all...)), do: "SELECT lo_create(4711)", undo: "SELECT lo_unlink(4711)", want: "large object 4711"},
		"hidden view":    {cfg: maskDB("postgres", "hr.people.note", "redact"), do: "CREATE FUNCTION sly() RETURNS SETOF text LANGUAGE plpgsql AS 'BEGIN RETURN QUERY SELECT email::text FROM public.later; END'; CREATE MATERIALIZED VIEW sly_view AS SELECT 'x'::text AS email; CREATE MATERIALIZED VIEW later AS SELECT email FROM hr.people; CREATE MATERIALIZED VIEW reader AS SELECT * FROM sly(); DROP MATERIALIZED VIEW later; CREATE MATERIALIZED VIEW later AS SELECT email FROM hr.people", undo: "DROP MATERIALIZED VIEW reader, later, sly_view; DROP FUNCTION sly()", want: "refresh public.reader"},
	} {
		t.Run(name, func(t *testing.T) {
			if x.do != "" {
				c.run(x.do)
				defer c.run(x.undo)
			}
			before, err := contentOf(c.dbConn)
			if x.want != "42501" && err != nil { // such a table cannot be read either
				t.Fatal(err)
			}
			done, err := c.mask(t.Context(), x.cfg, testMaskKey)
			if err == nil || done != nil || !strings.Contains(err.Error(), x.want) || strings.Contains(err.Error(), "corp.test") {
				t.Fatalf("%+v %v, want %q", done, err, x.want)
			}
			if after, _ := contentOf(c.dbConn); after != before {
				t.Error("the copy was changed in part")
			}
		})
	}
	if _, err := c.mask(t.Context(), sensitive(maskDB("postgres", all...)), testMaskKey); err != nil {
		t.Errorf("a database that is covered: %v", err)
	}
}

// With isolation_mode managed_postgres the other databases may stay open to
// PUBLIC, but nothing in them may be of use to a copy's login.
func TestShadowManagedPostgres(t *testing.T) {
	root := openCluster(t)
	const name = "seigo_shadow_managed"
	root.drops("DROP DATABASE IF EXISTS seigo_base_managed WITH (FORCE)", "DROP ROLE IF EXISTS seigo_base_managed",
		"DROP DATABASE IF EXISTS "+name+" WITH (FORCE)", "DROP ROLE IF EXISTS "+name, "DROP DATABASE IF EXISTS managedprod WITH (FORCE)", "DROP DATABASE IF EXISTS neighbor WITH (FORCE)",
		"DROP ROLE IF EXISTS managed_owner")
	// No superuser, as on a managed server.
	root.run("CREATE ROLE managed_owner LOGIN CREATEDB CREATEROLE PASSWORD 'pw'", "CREATE DATABASE managedprod OWNER managed_owner", "CREATE DATABASE neighbor")
	prod := root.connect(root.address("managed_owner", "pw", "managedprod"))
	prod.run("CREATE TABLE t (a int)", "INSERT INTO t VALUES (1)")
	neighbor := root.connect(root.address("", "", "neighbor"))
	neighbor.run("CREATE TABLE theirs (a int)", "CREATE EXTENSION pg_stat_statements")
	t.Setenv("MANAGED_DSN", root.address("managed_owner", "pw", "managedprod"))
	create := func(mode string) (*DBBranch, error) {
		t.Helper()
		p, err := openBranches(&config.ShadowDatabase{Driver: "postgres", DSNEnv: "MANAGED_DSN", PGBinDir: os.Getenv("SEIGO_SHADOW_PG_BIN"), IsolationMode: mode}, filepath.Join(t.TempDir(), "snapshot"), "seigo_base_managed")
		if err != nil {
			t.Fatal(err)
		}
		base, err := p.Prepare(t.Context()) // its database has a login too, so this may refuse already
		if err != nil {
			return nil, err
		}
		return p.Create(t.Context(), name, base)
	}
	refused := func(mode, why string) {
		t.Helper()
		if _, err := create(mode); err == nil || !strings.Contains(err.Error(), why) {
			t.Errorf("mode %q: %v, want %q", mode, err, why)
		}
		if n := root.text("SELECT (SELECT count(*) FROM pg_database WHERE datname='" + name + "')+(SELECT count(*) FROM pg_roles WHERE rolname='" + name + "')"); n != "0" {
			t.Fatalf("mode %q left something behind", mode)
		}
	}
	const managed = config.IsolationManaged
	refused("", "neighbor")                                        // never without the operator's word
	refused(managed, "REVOKE CONNECT ON DATABASE \"managedprod\"") // production itself has to be closed
	prod.run("REVOKE CONNECT ON DATABASE managedprod FROM PUBLIC") // which its owner can do
	refused("", "neighbor")                                        // still not
	neighbor.run("GRANT SELECT (a) ON theirs TO PUBLIC")           // one column will do
	refused(managed, "the relation theirs")
	neighbor.run("REVOKE SELECT (a) ON theirs FROM PUBLIC", "CREATE FUNCTION peek() RETURNS bigint LANGUAGE sql SECURITY DEFINER AS 'SELECT count(*) FROM theirs'")
	refused(managed, "routine peek()")
	neighbor.run("DROP FUNCTION peek()", "CREATE EXTENSION postgres_fdw", "CREATE SERVER way_out FOREIGN DATA WRAPPER postgres_fdw", "GRANT USAGE ON FOREIGN SERVER way_out TO PUBLIC")
	refused(managed, "foreign server way_out")
	neighbor.run("DROP SERVER way_out")
	// A schema that is closed stops only who looks up a name.
	neighbor.run("CREATE SCHEMA closed", "CREATE FUNCTION closed.peek(int, int) RETURNS bigint LANGUAGE sql SECURITY DEFINER AS 'SELECT count(*) FROM public.theirs'",
		"CREATE OPERATOR public.<?> (LEFTARG=int, RIGHTARG=int, FUNCTION=closed.peek)", "SET ROLE managed_owner")
	if got := neighbor.text("SELECT 1 <?> 2"); got != "0" {
		t.Fatalf("the operator of the test gives %s", got)
	}
	neighbor.run("RESET ROLE")
	refused(managed, "routine closed.peek(integer,integer)")
	neighbor.run("DROP FUNCTION closed.peek CASCADE", "CREATE TABLE closed.hidden (a int)", "GRANT SELECT ON closed.hidden TO PUBLIC")
	refused(managed, "the relation closed.hidden")
	neighbor.run("DROP TABLE closed.hidden", "CREATE SEQUENCE closed.counter", "GRANT USAGE ON SEQUENCE closed.counter TO PUBLIC")
	refused(managed, "the relation closed.counter")
	neighbor.run("REVOKE USAGE ON SEQUENCE closed.counter FROM PUBLIC", "SELECT lo_create(4711)", "GRANT SELECT ON LARGE OBJECT 4711 TO PUBLIC")
	refused(managed, "the large object 4711")
	neighbor.run("REVOKE SELECT ON LARGE OBJECT 4711 FROM PUBLIC")
	root.run("ALTER DATABASE neighbor SET lo_compat_privileges=on")
	refused(managed, "the large object 4711")
	root.run("ALTER DATABASE neighbor RESET lo_compat_privileges")
	root.run("ALTER DATABASE neighbor CONNECTION LIMIT 0")
	refused(managed, "cannot look into it")
	root.run("ALTER DATABASE neighbor CONNECTION LIMIT -1")

	b, err := create(managed)
	if err != nil {
		t.Fatal(err)
	}
	if b.Base.Isolation != managed || !slices.Equal(b.Base.OpenDatabases, []string{"neighbor"}) {
		t.Errorf("the record says %+v", b.Base)
	}
	u, _, _, err := parseDSN("copy", b.Access.Database)
	if err != nil {
		t.Fatal(err)
	}
	if c, err := openConn(t.Context(), "postgres", strings.Replace(u, "/"+name+"?", "/managedprod?", 1)); err == nil {
		c.close()
		t.Error("the copy's login opens production")
	}
	copied := root.connect(b.Access.Database)
	if got := copied.text("SELECT count(*) FROM t"); got != "1" {
		t.Errorf("the copy has %s rows", got)
	}
	if got := root.text("SELECT has_database_privilege('managedprod','CONNECT')::text||(SELECT bool_or(acl.grantee=0) FROM pg_database, aclexplode(datacl) acl WHERE datname='" + name + "')"); got != "truefalse" {
		t.Errorf("the copy is open to PUBLIC: %s", got)
	}
}

// A verification has nobody who cleans up after a copy that was not returned.
func TestFailedMaskingLeavesNoCopy(t *testing.T) {
	t.Setenv("MASK_KEY", strings.Repeat("k", minMaskingKey))
	prod := filepath.Join(t.TempDir(), "prod.db")
	if err := os.WriteFile(prod, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := openConn(t.Context(), "sqlite", prod)
	if err != nil {
		t.Fatal(err)
	}
	defer c.close()
	execAll(t, c, litePeople...)
	m := NewManager(Options{Dir: t.TempDir(), Now: time.Now})
	for _, sub := range []string{"agent", "server"} {
		if err := os.MkdirAll(filepath.Join(m.dir("s1"), sub), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	files := func() string {
		found, _ := filepath.Glob(filepath.Join(m.dir("s1"), "*", "*"))
		for i := range found {
			found[i], _ = filepath.Rel(m.dir("s1"), found[i])
		}
		return strings.Join(found, " ")
	}
	for kind, want := range map[string]string{"null": "server/snapshot", "hash": "server/snapshot server/verify.db"} {
		cfg := maskDB("sqlite", "people.ssn", kind)
		cfg.Path = prod
		app := config.ShadowApp{Database: cfg}
		s := &Session{ID: "s1", DatabaseDriver: "sqlite"}
		if s.Copies, err = m.copiesOf(app, s); err != nil {
			t.Fatal(err)
		}
		name := m.dbName(app, s.ID, "verify")
		b, err := m.copyDatabase(t.Context(), app, s, name)
		if (err == nil) != (kind == "hash") {
			t.Fatalf("%s: %v", kind, err)
		}
		if err == nil && (b.Name != name || b.Access.Database != name) {
			t.Errorf("the copy is at %+v", b)
		}
		if got := files(); got != want {
			t.Errorf("%s: %s, want %s", kind, got, want)
		}
		_ = os.Remove(name)
	}
}

var maskedKeys = []string{
	`CREATE TABLE users (email varchar(60) PRIMARY KEY)`,
	`CREATE TABLE cascades (email varchar(60) REFERENCES users ON UPDATE CASCADE)`,
	`CREATE TABLE defers (email varchar(60) REFERENCES users DEFERRABLE)`,
	`INSERT INTO users VALUES ('ada@corp.test')`, `INSERT INTO cascades VALUES ('ada@corp.test')`, `INSERT INTO defers VALUES ('ada@corp.test')`,
}

// A masked key still joins, and one that would not is refused.
func maskKeys(t *testing.T, c *dbConn, driver string) {
	t.Helper()
	execAll(t, c, maskedKeys...)
	if done, err := c.mask(t.Context(), maskDB(driver, "users.email", "email"), testMaskKey); err == nil {
		t.Errorf("the reference of defers leads nowhere: %+v", done)
	}
	if _, err := c.mask(t.Context(), maskDB(driver, "users.email", "email", "defers.email", "email"), testMaskKey); err != nil {
		t.Fatal(err)
	}
	want := "user-" + testMaskKey.hash("ada@corp.test")[:24] + "@example.invalid"
	if got := joined(t, c, `SELECT u.email FROM users u JOIN cascades c ON c.email=u.email JOIN defers d ON d.email=u.email`); got != want {
		t.Errorf("the joined address is %q, want %q", got, want)
	}
}

func TestMaskKeysSQLite(t *testing.T) { maskKeys(t, liteCopy(t), "sqlite") }

func TestShadowMaskingKeysPostgres(t *testing.T) { maskKeys(t, maskedCluster(t).dbConn, "postgres") }
