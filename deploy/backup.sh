#!/bin/sh
# Snapshot the oracle db (and archive) with a timestamp. Run from cron, e.g.
#   */10 * * * * /var/lib/nostracle/backup.sh /var/lib/nostracle/data /backup/nostracle
# Copy the key ONCE to offline storage; it never changes.
# Ship BACKUP_DIR off the machine (rsync, restic, ...).
set -eu
DATA_DIR=${1:?data dir}
BACKUP_DIR=${2:?backup dir}
mkdir -p "$BACKUP_DIR"
ts=$(date -u +%Y%m%dT%H%M%SZ)
# events.json holds the state at one moment, events.journal what changed since. Copy the journal
# first: when a new pair is written in between, the newer events.json has all of the older journal.
[ -f "$DATA_DIR/events.journal" ] && cp "$DATA_DIR/events.journal" "$BACKUP_DIR/events-$ts.journal"
cp "$DATA_DIR/events.json" "$BACKUP_DIR/events-$ts.json"
[ -f "$DATA_DIR/events.archive.jsonl" ] && cp "$DATA_DIR/events.archive.jsonl" "$BACKUP_DIR/events.archive.jsonl"
# keep 7 days of snapshots
find "$BACKUP_DIR" \( -name 'events-*.json' -o -name 'events-*.journal' \) -mtime +7 -delete
