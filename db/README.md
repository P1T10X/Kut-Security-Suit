# Veritabanı
# Database

**Türkçe** · [English](#english)

PostgreSQL şeması sürümlü migrasyonlarla (goose) yönetilir: `db/postgres/migrations/`
(PostgreSQL 14+). Migrasyonlar ikiliye gömülüdür; `server/cmd/kutctl` onları uygular.
`schema.sql`, `00001_baseline.sql` ile aynı ifadelerin (goose notasyonu olmadan) anlık
görüntüsüdür; bir test ikisinin birebir aynı kalmasını doğrular.

## Kurulum

Bağlantı, `-dsn` ile ya da `KUT_MIGRATE_DATABASE_URL`, yoksa `KUT_DATABASE_URL`
ortam değişkeniyle verilir (her ikisinin `_FILE` biçimi de çalışır).

```bash
createdb kut
export KUT_DATABASE_URL='postgres://<sahip-rol>@<sunucu>/kut'
go run ./server/cmd/kutctl migrate up        # bekleyen migrasyonları uygular
go run ./server/cmd/kutctl migrate status    # her migrasyonun durumunu listeler
```

`migrate up` tekrar çalıştırılabilir; uygulanmış migrasyonlar atlanır.

- **Sunucu kendiliğinden migrasyon çalıştırmaz.** `c2`, yalnız `KUT_MIGRATE_ON_START=1`
  verilirse açılışta `migrate up` çalıştırır (varsayılan kapalı; demo modunda da çalışmaz).
  Üretimde `kutctl`'u sahip rolüyle ayrı bir adım olarak çalıştırın.
- Açılıştaki migrasyon DDL gerektirir; uygulama ayrıcalıksız bir rolle bağlanıyorsa o rol bunu
  yapamaz. Bu yüzden migrasyon bağlantısı sırayla `KUT_MIGRATE_DATABASE_URL`,
  `KUT_MIGRATE_DATABASE_URL_FILE`, yoksa `KUT_DATABASE_URL` değerinden alınır. Sahip bağlantısı
  yalnız migrasyon için açılıp hemen kapatılır; uygulama kendi `KUT_DATABASE_URL` bağlantısını
  kullanmaya devam eder. Sunucu bu değişkenleri okuduktan sonra ortamdan siler ve yalnız
  migrasyonu çalıştıran rolün adını loglar, bağlantı dizesini asla.
- Yeni şema değişiklikleri yalnız yeni bir `NNNNN_ad.sql` migrasyonu olarak eklenir;
  uygulanmış bir migrasyon düzenlenmez. `00001_baseline.sql` geri alınamaz (`Down` bilinçli
  olarak hata verir); yedekten dönün.

## Mevcut kurulumu migrasyonlara geçirme

`schema.sql` ile kurulmuş bir veritabanı veri değişikliği olmadan geçirilir:

İki yol vardır; ikisi birbirinin alternatifidir, art arda çalıştırılmaz (`up`'tan sonra baseline zaten uygulanmış olur ve `baseline`'ın yapacak işi kalmaz).

- **`migrate up` (varsayılan).** Baseline'ın ifadeleri tekrar çalıştırılabilir (`IF NOT EXISTS`,
  korumalı `DO` blokları) ve eksik tabloları, indeksleri, enum tiplerini ve politikaları
  oluşturur. Var olan nesnelerin içini yükseltmez: `CREATE TABLE IF NOT EXISTS` eski bir tablonun
  sütunlarını, korumalı `DO` blokları var olan bir enum'un değerlerini olduğu gibi bırakır; yalnız
  baseline'ın açıkça `ADD COLUMN IF NOT EXISTS` ile eklediği sütunlar tamamlanır. Baseline'dan çok
  eski bir şema bu yüzden `up` ile tam yükseltilmez. Aralığı baseline'ın `event_logs` bölümleriyle
  çakışan ama adı farklı bir bölüm varsa `up` hata verir ve işlemi geri alır; veri değişmez, ama
  önce çakışan bölüm giderilmelidir. Ayrıca `devices_mac_address_bidx_key` kısıtını siler (`DROP CONSTRAINT`). Politika ve trigger'ları
  yeniden oluşturduğu için ACCESS EXCLUSIVE tablo kilidi alır; kilit beklemesi
  `KUT_MIGRATE_LOCK_TIMEOUT` (varsayılan `30s`) ile sınırlıdır.
  ```bash
  go run ./server/cmd/kutctl migrate up
  ```
- **`migrate baseline`.** Yalnızca veritabanı zaten baseline'ın son biçimindeyse kullanılır: baseline'ı
  uygulanmış olarak işaretler, tablo kilidi almaz ve saklama işinin sildiği `event_logs` bölümlerini
  yeniden oluşturmaz. Baseline'ın oluşturduğu herhangi bir nesne (tablo, RLS ayarı, politika, trigger,
  enum, sütun, rol) eksikse reddeder ve eksikleri listeler; bu durumda `migrate up` çalıştırın.
  ```bash
  go run ./server/cmd/kutctl migrate baseline
  go run ./server/cmd/kutctl migrate up        # yalnız sonraki migrasyonları uygular
  ```

## Roller

| Rol | Amaç |
|---|---|
| sahip / migrasyon rolü | Migrasyonları çalıştıran oturum açma rolü. Tüm nesnelere sahiptir ve DDL'i (örn. `event_logs` bölüm bakımı) yalnız o yapar. Operatör oluşturur; öneri: `kut_owner`. |
| `kut_app` | Uygulama rolü: `NOSUPERUSER NOBYPASSRLS`, DDL yok. `NOLOGIN` oluşturulur. |
| `kut_admin` | RLS bypass politikalarının hedefi (`NOLOGIN`); baseline oluşturur, değiştirilmez. |
| `kut_platform` | Platform genelindeki (kiracılar arası) işlemler için `NOLOGIN` rol; `kut_admin` üyesidir ve tablo yetkileri ona verilir. `kut_app` hiçbir zaman üyesi olmamalıdır. Oturum açma bilgisini operatör verir. |

SQL dosyalarında parola yoktur. Oturum açma bilgisini operatör verir:

```sql
ALTER ROLE kut_app WITH LOGIN PASSWORD '<operatör-parolası>';
GRANT CONNECT ON DATABASE kut TO kut_app;
```

Uygulama rolünü sağlayıcı konsolundan değil, burada anlatıldığı gibi SQL ile oluşturun: bazı yönetilen hizmetler konsolda oluşturulan kullanıcılara yönetici rolü verir (örn. Cloud SQL'de `cloudsqlsuperuser`) ve migrasyon bu durumda bilerek durur.

`00002_database_roles.sql` şu yetkileri verir:

- `USAGE ON SCHEMA public`.
- `SELECT, INSERT, UPDATE, DELETE`: `devices, enrollment_tokens, agent_certificates, policies,
  policy_rules, device_policies, ota_releases, event_logs, event_ack, discovered_hosts,
  device_commands, artifacts, scim_users, cases, verify_checks, tokens, msp_customers, admins,
  pending_wipes, incidents, saved_searches`.
- `SELECT, INSERT` (yalnız ekleme): `audit_log, evidence_custody`.
- `TRUNCATE`, `REFERENCES`, `TRIGGER`, DDL ve başka hiçbir yetki yoktur. Sonradan eklenen
  tablolara `kut_app` yetkisini o tabloyu ekleyen migrasyon açıkça verir.

`00003_role_hardening.sql` şunları ekler: `kut_assert_app_role(rol)` koruması, `kut_platform` rolü ve
yetkileri, `kut_app` için `tokens`, `msp_customers`, `discovered_hosts` yetkilerinin kaldırılması ile
`ota_releases` üzerinde yalnız `SELECT`, ve `public` şemasında `CREATE` yetkisinin `PUBLIC` ile
`kut_app`ten alınması. Koruma, `kut_app` şunlardan biriyse migrasyonu durdurur ve düzeltici ifadeyi
yazar: süper kullanıcı, `BYPASSRLS`, `CREATEROLE`, `CREATEDB` ya da `REPLICATION`; doğrudan ya da
dolaylı olarak `kut_admin`, `kut_platform`, bu özelliklerden birine sahip bir rol ya da `pg_` ile
başlayan bir rolün üyesi; ya da nesne sahibi bir rolün (örn. migrasyon rolü) kendisi veya üyesi.
Çözüm: `REVOKE <rol> FROM kut_app` ya da
`ALTER ROLE kut_app NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION`.

Yeni kurulum için güvenli üretim sırası (süper kullanıcı bir kez çalıştırır; sonra migrasyon rolünde CREATEROLE ve
ADMIN OPTION gerekmez):

```sql
CREATE ROLE kut_admin NOLOGIN;
CREATE ROLE kut_platform NOLOGIN;
GRANT kut_admin TO kut_platform;
CREATE ROLE kut_app NOLOGIN;
CREATE ROLE kut_owner LOGIN PASSWORD '<operatör-parolası>' NOSUPERUSER NOCREATEROLE NOCREATEDB NOBYPASSRLS;
GRANT kut_admin TO kut_owner;
ALTER DATABASE kut OWNER TO kut_owner;
-- PostgreSQL 14 ve 14 veya öncesinden yükseltilmiş kümelerde, kut veritabanına bağlıyken:
ALTER SCHEMA public OWNER TO kut_owner;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
```

Bunun yerine migrasyon rolüne `CREATEROLE` verilirse (PostgreSQL 16 ve sonrasında ayrıca
`GRANT kut_admin TO <migrasyon-rolü> WITH ADMIN OPTION`), migrasyon `kut_platform` rolünü kendisi
oluşturur. PostgreSQL 16 öncesinde `CREATEROLE` süper kullanıcıya yakındır (`pg_*` rollerini kendine
verebilir); üretimde verilmemelidir. Hak yoksa migrasyon, çalıştırılacak ifadeyi söyleyen bir hata ile durur.

PostgreSQL 15 öncesinde `public` şemasının sahibi kurulumu yapan süper kullanıcıdır; yalnız sahibi
`PUBLIC`ten `CREATE` alabilir. Şema sahibi migrasyon rolü değilse migrasyon başarısız olmaz, uyarı verir
(kutctl ve migrate-on-start uyarıyı stderr'e yazar); şemanın sahibi olarak
`REVOKE CREATE ON SCHEMA public FROM PUBLIC; GRANT CREATE ON SCHEMA public TO <migrasyon-rolü>;`
çalıştırın. PostgreSQL 14 Kasım 2026'da desteğini yitirdi (postgresql.org/support/versioning); 16 veya
daha yenisi önerilir. 14, yukarıdaki şema sahibi adımıyla çalışmaya devam eder.

Rol migrasyonlarını üretimde geri almayın: roller ve üyelikler küme geneline aittir, diğer veritabanları
bunlara dayanabilir. `00003` `Down`u yalnız bu veritabanındaki yetkileri geri verir; rolleri silmez.
`00002` `Down`u `DROP ROLE kut_app` çalıştırır ve başka veritabanlarında yetki varsa başarısız olur.

**Uygulama henüz `kut_app` ile bağlanmaz.** Kiracı bağlamı (her işlemde
`SET LOCAL app.tenant_id`) henüz bağlanmadı; `FORCE ROW LEVEL SECURITY` altında `kut_app`
hiç satır görmez. Rol geçişi, kiracı bağlamının bağlanmasıyla birlikte yapılacaktır. Geçişte
ayrıca `event_logs` bölüm oluşturma/silme (`retention.go`) sahip rolüne taşınmalıdır; `kut_app`
DDL yapamaz.

## Veritabanı testlerini yerelde çalıştırma

`go test -run PG ./server/internal/dbmigrate/...` gerçek bir PostgreSQL ister; bağlantı dizesi
yoksa testler atlanır. İki bağlantı dizesi okunur:

- `KUT_TEST_OWNER_DATABASE_URL`: sahip rolü (`CREATEDB`); geçici veritabanı açar, migrasyon uygular, satır tohumlar.
- `KUT_DATABASE_URL`: `kut_app` girişi; satır düzeyi güvenlik testleri `SET ROLE` olmadan bununla bağlanır.

Sahip rolü ve `kut_app` girişi için `scripts/ci-db-bootstrap.sql` kullanılabilir: süper kullanıcıyla
bir kez migrasyondan önce, bir kez sonra çalıştırın (ikinci çalıştırma `kut_app`'e giriş yetkisi verir).
Yalnız `KUT_DATABASE_URL` verilirse sahip bağlantısı olarak da o kullanılır; bu rol `kut_app`
değilse satır düzeyi güvenlik testi yerelde atlanır, `CI=true` iken ise başarısız olur.
Bu script yalnız atılabilir test veritabanları içindir; üretimde kullanılmaz.

## Notlar

- **Blind index (HMAC):** `*_bidx` sütunları uygulama katmanında
  `HMAC-SHA256(sunucu_gizli_anahtarı, normalize_değer)` ile üretilir. Düz hash
  kullanmayın (MAC adres uzayı brute-force'a açıktır).
- **At-rest şifreleme:** `event_logs` sorgulanabilir kalması için alan-bazlı
  şifrelenmez; gizliliği şifreli tablespace / disk (TDE) düzeyinde sağlanır.
  Serbest-metin kimlik alanları (`*_encrypted`) `pgcrypto` ile şifrelidir.
- **Partition yönetimi:** `event_logs` RANGE partition'lıdır. Üretimde
  `pg_partman` veya bir cron görevi ile gelecek partition'lar önceden
  oluşturulmalı ve saklama süresi dolanlar DROP edilmelidir (bkz. `docs/kvkk.md`).

---

# English

The PostgreSQL schema is managed with versioned migrations (goose) in
`db/postgres/migrations/` (PostgreSQL 14+). The migrations are embedded in the binary and
applied by `server/cmd/kutctl`. `schema.sql` is the same statements as `00001_baseline.sql`
without the goose annotations; a test keeps the two identical.

## Setup

The connection comes from `-dsn`, else `KUT_MIGRATE_DATABASE_URL`, else `KUT_DATABASE_URL`
(each also accepts a `_FILE` variant).

```bash
createdb kut
export KUT_DATABASE_URL='postgres://<owner-role>@<host>/kut'
go run ./server/cmd/kutctl migrate up        # apply pending migrations
go run ./server/cmd/kutctl migrate status    # list each migration and its state
```

`migrate up` can be re-run; applied migrations are skipped.

- **The server never migrates on its own.** `c2` runs `migrate up` at start only when
  `KUT_MIGRATE_ON_START=1` is set (default off). In production run `kutctl` as a separate
  step with the owner role. It does not run in demo mode.
- Migrating needs DDL, which an unprivileged application role cannot run. The migration therefore
  connects with `KUT_MIGRATE_DATABASE_URL`, else `KUT_MIGRATE_DATABASE_URL_FILE`, else
  `KUT_DATABASE_URL`. The owner connection is opened only for the migration and closed right
  after; the application keeps using its own `KUT_DATABASE_URL`. The server removes these
  variables from the environment once read, and logs only the name of the role that ran the
  migration, never the connection string.
- Schema changes are added only as a new `NNNNN_name.sql` migration; an applied migration is
  never edited. `00001_baseline.sql` cannot be rolled back (its `Down` fails on purpose);
  restore from a backup instead.

## Adopting migrations on an existing installation

A database created from `schema.sql` moves to migrations without any data change:

There are two options. They are alternatives, not consecutive steps: after `up` the baseline has already run, so `baseline` has nothing left to do.

- **`migrate up` (default).** The baseline statements can be re-run (`IF NOT EXISTS`, guarded `DO`
  blocks) and create any missing tables, indexes, enum types and policies. It does not upgrade
  existing objects in place: `CREATE TABLE IF NOT EXISTS` leaves an older table's columns as they
  are and the guarded `DO` blocks leave an existing enum's values as they are; only the columns the
  baseline adds with an explicit `ADD COLUMN IF NOT EXISTS` are filled in. A schema much older than
  the baseline is therefore not fully upgraded by `up`. If a differently named `event_logs`
  partition overlaps the range of a baseline partition, `up` fails and rolls back; nothing is
  changed, but the overlapping partition has to be resolved first. It also drops the `devices_mac_address_bidx_key` constraint (`DROP CONSTRAINT`). It recreates policies
  and triggers, which takes ACCESS EXCLUSIVE table locks; the wait for a lock is capped by
  `KUT_MIGRATE_LOCK_TIMEOUT` (default `30s`).
  ```bash
  go run ./server/cmd/kutctl migrate up
  ```
- **`migrate baseline`.** Use it only when the database is already in the baseline's final shape: it
  records the baseline as applied, takes no table locks and does not recreate `event_logs` partitions
  that retention dropped. It refuses a database missing any object the baseline creates (tables,
  row-level security settings, policies, triggers, enums, columns, the `kut_admin` role) and lists
  what is missing; run `migrate up` in that case.
  ```bash
  go run ./server/cmd/kutctl migrate baseline
  go run ./server/cmd/kutctl migrate up        # applies only the later migrations
  ```

## Roles

| Role | Purpose |
|---|---|
| owner / migration role | The login that runs migrations. It owns every object and is the only role that performs DDL (for example `event_logs` partition upkeep). The operator creates it; suggested name `kut_owner`. |
| `kut_app` | The application role: `NOSUPERUSER NOBYPASSRLS`, no DDL. Created `NOLOGIN`. |
| `kut_admin` | Target of the row-level-security bypass policies (`NOLOGIN`); created by the baseline and left unchanged. |
| `kut_platform` | `NOLOGIN` role for cross-tenant platform operations; a member of `kut_admin`, and the holder of the table privileges. `kut_app` must never be a member. The operator attaches a login. |

No SQL file contains a password. The operator supplies the login:

```sql
ALTER ROLE kut_app WITH LOGIN PASSWORD '<operator-password>';
GRANT CONNECT ON DATABASE kut TO kut_app;
```

Create the application role with SQL as described here, not through a provider console: some managed services give console-created users an administrative role (for example `cloudsqlsuperuser` on Cloud SQL), and the migration then stops by design.

`00002_database_roles.sql` grants:

- `USAGE ON SCHEMA public`.
- `SELECT, INSERT, UPDATE, DELETE` on `devices, enrollment_tokens, agent_certificates,
  policies, policy_rules, device_policies, ota_releases, event_logs, event_ack,
  discovered_hosts, device_commands, artifacts, scim_users, cases, verify_checks, tokens,
  msp_customers, admins, pending_wipes, incidents, saved_searches`.
- `SELECT, INSERT` only (append-only) on `audit_log, evidence_custody`.
- No `TRUNCATE`, `REFERENCES`, `TRIGGER`, DDL or anything else. A table added later gets
  `kut_app` access only if the migration that adds it grants it explicitly.

`00003_role_hardening.sql` adds the `kut_assert_app_role(role)` guard, the `kut_platform` role and its
privileges, removes `kut_app` access to `tokens`, `msp_customers` and `discovered_hosts`, leaves it
`SELECT` only on `ota_releases`, and revokes `CREATE` on schema `public` from `PUBLIC` and `kut_app`.
The guard stops the migration, and prints the statement that fixes it, when `kut_app` is a superuser or has
`BYPASSRLS`, `CREATEROLE`, `CREATEDB` or `REPLICATION`; is a member, directly or indirectly, of
`kut_admin`, `kut_platform`, a role with one of those attributes or any role named `pg_*`; or is, or is a
member of, a role that owns objects (for example the migration role). Fix it with
`REVOKE <role> FROM kut_app` or
`ALTER ROLE kut_app NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION`.

Safe production sequence for a new installation. A superuser runs this once; the migration role then needs neither CREATEROLE
nor ADMIN OPTION:

```sql
CREATE ROLE kut_admin NOLOGIN;
CREATE ROLE kut_platform NOLOGIN;
GRANT kut_admin TO kut_platform;
CREATE ROLE kut_app NOLOGIN;
CREATE ROLE kut_owner LOGIN PASSWORD '<operator-password>' NOSUPERUSER NOCREATEROLE NOCREATEDB NOBYPASSRLS;
GRANT kut_admin TO kut_owner;
ALTER DATABASE kut OWNER TO kut_owner;
-- PostgreSQL 14, and clusters upgraded from 14 or earlier, connected to the kut database:
ALTER SCHEMA public OWNER TO kut_owner;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
```

Alternatively give the migration role `CREATEROLE` (and, on PostgreSQL 16 and later,
`GRANT kut_admin TO <migration-role> WITH ADMIN OPTION`) and the migration creates `kut_platform` itself.
Before PostgreSQL 16, `CREATEROLE` is close to superuser (it can hand itself any `pg_*` role) and should
not be given in production. Without the right the migration stops with an error naming the statement to run.

Before PostgreSQL 15 the schema `public` belongs to the superuser that set up the server, and only its
owner can take `CREATE` from `PUBLIC`. When the migration role does not own the schema the migration does
not fail but warns (kutctl and migrate-on-start print the warning to stderr); as the schema owner run
`REVOKE CREATE ON SCHEMA public FROM PUBLIC; GRANT CREATE ON SCHEMA public TO <migration-role>;`.
PostgreSQL 14 reached end of life in November 2026 (postgresql.org/support/versioning); use 16 or newer.
14 keeps working with the schema-owner step above.

Do not roll role migrations back in production: roles and memberships are cluster-wide and other
databases may depend on them. The `Down` of `00003` only restores this database's privileges and
never drops a role. The `Down` of `00002` runs `DROP ROLE kut_app` and fails while other databases
hold privileges for it.

**The application does not connect as `kut_app` yet.** The tenant context (`SET LOCAL
app.tenant_id` in every transaction) is not wired, and under `FORCE ROW LEVEL SECURITY`
`kut_app` sees no rows. The switch happens together with that wiring. It also requires moving
`event_logs` partition creation and removal (`retention.go`) to the owner role, because
`kut_app` cannot run DDL.

## Running the database tests locally

`go test -run PG ./server/internal/dbmigrate/...` needs a real PostgreSQL; the tests skip when
no connection string is set. Two connection strings are read:

- `KUT_TEST_OWNER_DATABASE_URL`: owner role (`CREATEDB`); creates scratch databases, applies migrations, seeds rows.
- `KUT_DATABASE_URL`: the `kut_app` login; the row-level security tests connect with it, without `SET ROLE`.

`scripts/ci-db-bootstrap.sql` sets up the owner role and the `kut_app` login: run it as a
superuser once before the migrations and once after (the second run gives `kut_app` its login).
If only `KUT_DATABASE_URL` is set it doubles as the owner connection; when that role is not
`kut_app` the row-level security test is skipped locally and fails when `CI=true`.
The script is only for disposable test databases; do not use it in production.

## Notes

- **Blind index (HMAC):** the `*_bidx` columns are produced at the application layer
  as `HMAC-SHA256(server_secret_key, normalized_value)`. Do not use a plain hash (the
  MAC address space is open to brute force).
- **At-rest encryption:** `event_logs` is not field-level encrypted so it stays
  queryable; its confidentiality is provided at the encrypted-tablespace / disk (TDE)
  level. Free-text identity fields (`*_encrypted`) are encrypted with `pgcrypto`.
- **Partition management:** `event_logs` is RANGE-partitioned. In production, future
  partitions must be pre-created and elapsed ones DROPped via `pg_partman` or a cron
  job (see `docs/kvkk.md`).
