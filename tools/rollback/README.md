# PasarGuard rollback procedures

Two scripts, for the two images a database may have to go back to. Both run without the panel and both report
first; nothing is changed until you say so.

| Going back to | Script | What it does |
| --- | --- | --- |
| the client's current image (`b5ac5f58…`), after the OpenVPN image ran on the database | `before_old_image.py` | removes OpenVPN and stamps the previous revision; keeps every other row |
| the image before the dev upgrade | `rollback_schema.py` | reverses the five schema changes of the dev upgrade, keeping every row |

## The three procedures

Do them in this order. Each one starts from the state the previous one left.

### 1. OpenVPN image → the client's current image (`b5ac5f58…`)

The current image refuses to start on a database the OpenVPN image has run on: it does not know revision
`7c1e4a9b3d02`, and its core-type enum has no `openvpn`. So the OpenVPN rows go first, then the image changes.

```bash
cd /opt/pasarguard && docker compose stop pasarguard
docker run --rm --network host -v "$PWD/tools/rollback:/tool:ro" --entrypoint python \
  <OpenVPN panel image> /tool/before_old_image.py \
  --url "mysql+pymysql://root:PASSWORD@127.0.0.1:3306/pasarguard"            # report only
docker run --rm --network host -v "$PWD/tools/rollback:/tool:ro" --entrypoint python \
  <OpenVPN panel image> /tool/before_old_image.py \
  --url "mysql+pymysql://root:PASSWORD@127.0.0.1:3306/pasarguard" --yes      # do it
```

The script refuses while another session has the database open, which a running panel always has. Stop the
panel first; `--force` overrides that only when you know nothing else is using the database.

What it removes: every OpenVPN core, the inbound of each of its instances and the hosts on them, the groups
that are left with no inbound, and the OpenVPN credentials of the users who had them. What it never touches:
xray, WireGuard and MTProto cores, hosts, admins, and every user row. A user whose only group was an OpenVPN
group keeps its row, traffic and other settings; the script lists those users. The enum value stays in the
column; the current image does not care.

Then put the current image back in `docker-compose.yml` and start it:

```bash
docker compose up -d pasarguard
```

### 2. Current image → before the dev upgrade

Run procedure 1 first (if the OpenVPN image ever ran on the database), then `rollback_schema.py` as its own
README section describes:

```bash
docker run --rm --network host \
  -v "$PWD/tools/rollback:/tool:ro" -v "$PWD/pre-upgrade.sql.gz:/backup.sql.gz:ro" \
  --entrypoint sh <current panel image> -c \
  'zcat /backup.sql.gz > /tmp/pre.sql && cd /tool && python rollback_schema.py --url "mysql+pymysql://root:PASSWORD@127.0.0.1:3306/pasarguard" --backup /tmp/pre.sql'
```

Read the report, then add `--apply` and run it again. It removes the `mtproto` object from every Telegram user:
that is what "before the dev upgrade" means, and after it those users have no credentials until they are
created again. Put the pre-dev image back in `docker-compose.yml` and start it.

### 3. Forward again

Start the OpenVPN image: `start.sh` runs `alembic upgrade head`, which re-applies `7c1e4a9b3d02` on its own.

```bash
docker compose up -d pasarguard
```

Then recreate the OpenVPN core in the dashboard. Procedure 1 deleted it together with its inbound, hosts and
groups, and cleared the users' credentials, so those are made again: the core with a new PKI, an inbound per
instance, the hosts, and the groups. Every OpenVPN user then gets a new password and must download the `.ovpn`
file again.

---

# `rollback_schema.py`

Returns an upgraded PasarGuard database to the schema the previous panel image starts on, **keeping every row**.

Starting the newer panel rewrote the schema in five places, and the previous image refuses to start on that schema.
Going back normally means restoring a backup and losing everything written since the upgrade. This reverses only
those five changes, in place:

| Change made by the upgrade | What the rollback does |
| --- | --- |
| `nodes.certificate_sha256` | column dropped |
| `hosts.noise_settings` | column restored (NULL, or refilled from the pre-upgrade dump) |
| `notification_reminders.for_chat` | column dropped, together with rows marked as chat reminders |
| `settings.notification_enable` | the four chat-reminder keys removed |
| `users.proxy_settings` | the `mtproto` object removed |

It supports MySQL and MariaDB. It refuses to touch anything unless the pre-upgrade dump and the live database agree
about the row counts it is about to keep, and it backs up each affected table before changing it.

## Use

1. Stop the panel: `cd /opt/pasarguard && docker compose stop pasarguard`
2. **Report only** — nothing is changed:

   ```bash
   python rollback_schema.py --url "mysql+pymysql://root:PASSWORD@127.0.0.1:3306/pasarguard" --backup /path/pre-upgrade.sql
   ```

3. If the report is what you expect, add `--apply`.
4. Put the previous image back in `docker-compose.yml` and start the panel.

The script needs `sqlalchemy` and `pymysql`. Both are in the panel image, so it can run from there without
installing anything on the host:

```bash
docker run --rm --network host \
  -v "$PWD:/tool:ro" -v "$PWD/pydeps:/deps:ro" -v "$PWD/pre-upgrade.sql.gz:/backup.sql.gz:ro" \
  -e PYTHONPATH=/deps --entrypoint sh <previous panel image> -c \
  'zcat /backup.sql.gz > /tmp/pre.sql && cd /tool && python rollback_schema.py --url "..." --backup /tmp/pre.sql'
```

`dump_hosts.py` is the parser the script uses to read the hosts section of the dump; keep both files together.

## Tests

The script only matters on MySQL, so the tests run against a real MySQL database that has been through the panel
upgrade. Build one from a pre-upgrade backup by starting the newer panel image on it once, then:

```bash
ROLLBACK_TEST_URL="mysql+pymysql://root:testroot@127.0.0.1:13307/rb_migrated" \
ROLLBACK_TEST_ADMIN_URL="mysql+pymysql://root:testroot@127.0.0.1:13307/" \
  python -m pytest -v
```

Without those two variables the suite is skipped, with the reason shown.

Each test copies the database into a scratch schema, so the suite can be re-run.
