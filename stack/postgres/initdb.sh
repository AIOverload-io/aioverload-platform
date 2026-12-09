#!/bin/bash
# First-boot initialization of the stack's Postgres: one user and one
# database per service, each user owning only its own database. Runs once,
# on an empty data directory (the postgres image's initdb.d contract); the
# generated passwords arrive from the container environment
# (secrets/postgres.env). The passwords are hex-only, so the SQL quoting
# below is safe.
set -euo pipefail

for service in iam sandbox harness launcher connectors workflows workitems; do
    var="$(echo "$service" | tr '[:lower:]' '[:upper:]')_DB_PASSWORD"
    password="${!var:?the $var environment variable is required}"
    psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname postgres <<-SQL
        CREATE USER $service WITH PASSWORD '$password';
        CREATE DATABASE $service OWNER $service;
SQL
done
