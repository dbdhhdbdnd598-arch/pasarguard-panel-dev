# PasarGuard schema rollback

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
