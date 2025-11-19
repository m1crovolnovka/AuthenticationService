CREATE EXTENSION IF NOT EXISTS "pgcrypto";

CREATE TABLE users (
                       id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
                       login VARCHAR(255) UNIQUE NOT NULL,
                       password VARCHAR(255) NOT NULL,
                       role VARCHAR(50) NOT NULL CHECK (role IN ('ADMIN', 'USER'))
);

CREATE INDEX idx_users_login ON users(login);

INSERT INTO users (login, password, role)
VALUES ('admin@example.com', '$2a$12$NMHxHTnIoSEzNuEySAf2oO7rOk2IG4BoXXlexKD3vQeJLGRRhqm/2', 'ADMIN');