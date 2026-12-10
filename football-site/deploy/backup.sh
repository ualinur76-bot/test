#!/bin/sh
# Ежедневная копия базы (добавьте в cron: 0 3 * * * /srv/start/deploy/backup.sh)
mkdir -p /srv/backups
sqlite3 /srv/start/instance/site.db ".backup '/srv/backups/site-$(date +%F).db'"
find /srv/backups -name 'site-*.db' -mtime +30 -delete
