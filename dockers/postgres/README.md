# Shared PostgreSQL

Independent PostgreSQL 17 Compose deployment for standalone Heming collaboration providers. The `heming-postgres` Compose project owns the database process and data; applications join the internal `heming-databases` Docker network and connect to `heming-postgres:5432`. PostgreSQL publishes no host port.

| Client | Database | Login | Ownership |
| --- | --- | --- | --- |
| Forgejo | `forgejo` | `forgejo` | Its database and objects |
| Stalwart | `stalwart` | `stalwart` | Its data, blob, and search stores |

Additional plugin or extension services can be added through `HEMING_POSTGRES_CLIENTS` in `.env` (comma-separated lowercase identifiers) before running `configure.py init` and `configure.py provision`.

Application logins are unprivileged (`NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION`). Each owning role can connect only to its own database. The private `.env` file stores the PostgreSQL administrator password and separate application passwords. Application services receive only their own client password and never the administrator password.

## Start and Verify

From the repository root on the target host:

```bash
bash dockers/postgres/up.sh
pixi run python dockers/postgres/configure.py verify
docker compose --env-file dockers/postgres/.env \
  -f dockers/postgres/compose.yaml ps
```

`up.sh` initializes owner-private configuration, starts PostgreSQL, provisions the declared roles and databases, and verifies ownership and cross-database isolation. Repeating it preserves existing data and generated passwords.

Data lives in `.data/postgres/` beside this README. Keep `.env`, `.data/`, `.run/`, and `.backups/` ignored by Git and back up logical dumps (`pg_dump`/`pg_restore`) together with role credentials before retiring host storage.
