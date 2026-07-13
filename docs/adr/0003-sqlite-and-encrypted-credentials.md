# SQLite for Center state; credentials encrypted at rest

Single-node small-team deployment on a memory/disk-constrained VPS favors SQLite (one file, simple backup) over the co-located PostgreSQL. Host Credentials (passwords and private keys) are encrypted at rest with a configured master key; only password hashes for Users use a standard password KDF (e.g. bcrypt/argon2).
