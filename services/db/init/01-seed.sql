-- Sirius Bank — customer database seed
-- NOTE: All data below is entirely fictional and generated for this demo lab.
--       SSNs/accounts are fake and follow obviously-synthetic patterns.

CREATE TABLE IF NOT EXISTS customers (
    id             SERIAL PRIMARY KEY,
    username       VARCHAR(64)  UNIQUE NOT NULL,
    -- Plaintext password on purpose: weak-by-design so the demo shows credential exposure.
    password       VARCHAR(128) NOT NULL,
    full_name      VARCHAR(128) NOT NULL,
    ssn            VARCHAR(11)  NOT NULL,          -- fake: 900-xx-xxxx range (never issued)
    email          VARCHAR(128) NOT NULL,
    address        VARCHAR(256) NOT NULL,
    account_number VARCHAR(20)  NOT NULL,
    balance        NUMERIC(12,2) NOT NULL DEFAULT 0.00
);

-- Audit log the api writes to (gives Cortex/DB a transaction trail to show).
CREATE TABLE IF NOT EXISTS transactions (
    id          SERIAL PRIMARY KEY,
    username    VARCHAR(64) NOT NULL,
    kind        VARCHAR(16) NOT NULL,             -- login | withdraw | transfer
    amount      NUMERIC(12,2) NOT NULL DEFAULT 0.00,
    note        VARCHAR(256),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- The victim: Susan Sterling, balance $5,000.00
INSERT INTO customers (username, password, full_name, ssn, email, address, account_number, balance) VALUES
    ('susan',  'Password123!', 'Susan Sterling',  '900-55-0142', 'susan.sterling@example.com',  '742 Evergreen Terrace, Springfield',   'SB-1000-4821', 5000.00),
    -- Filler customers so the exfiltrated dump looks like a real breach of PII.
    ('marcus', 'Marcus!2024',  'Marcus Delgado',  '900-61-7788', 'marcus.delgado@example.com',  '18 Rue de la Paix, Metropolis',        'SB-1000-3310', 1284.55),
    ('aisha',  'Aisha#pass9',  'Aisha Rahman',    '900-70-3391', 'aisha.rahman@example.com',    '55 Kingsway, Star City',               'SB-1000-9074',  9820.10),
    ('kenji',  'Kenji@home7',  'Kenji Watanabe',  '900-42-1156', 'kenji.watanabe@example.com',  '3-14 Sakura Ave, Central City',        'SB-1000-6642',   420.00),
    ('lena',   'Lena+bank1',   'Lena Novak',      '900-88-2043', 'lena.novak@example.com',      '9 Harbour Rd, Gotham',                 'SB-1000-2288', 15230.75),
    ('omar',   'Omar_2025x',   'Omar Haddad',     '900-33-9902', 'omar.haddad@example.com',     '221B Baker Street, Coast City',        'SB-1000-5519',  3050.00);

INSERT INTO transactions (username, kind, amount, note) VALUES
    ('susan', 'login', 0.00, 'initial account setup');
