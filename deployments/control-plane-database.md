# Control Plane database

PostgreSQL is the Control Plane's source of truth off chain. Back it up as you would any PostgreSQL database.

## After restoring a backup

The restored database has no record of the leases created since the backup was taken, so the Control Plane no longer ends them: each runs, and is counted, to the end of its term.
List the open leases of the Control Plane's account on the chain, and compare them with the database.
