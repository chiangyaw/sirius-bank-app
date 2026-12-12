-- Sirius Bank — customer database schema + filler data.
-- Shared by every platform (container, Linux VM, Windows Server).
-- Scenario-specific values (credentials, VIP victim, flags) are applied
-- afterwards by scenario.sql, so this file never contains secrets.
--
-- NOTE: All data below is entirely fictional and generated for this lab.
--       SSNs/accounts are fake and follow obviously-synthetic patterns.

CREATE TABLE IF NOT EXISTS customers (
    id             SERIAL PRIMARY KEY,
    username       VARCHAR(64)  UNIQUE NOT NULL,
    -- Plaintext password on purpose: weak-by-design so the lab shows credential exposure.
    password       VARCHAR(128) NOT NULL,
    full_name      VARCHAR(128) NOT NULL,
    ssn            VARCHAR(11)  NOT NULL,          -- fake: 900-xx-xxxx range (never issued)
    email          VARCHAR(128) NOT NULL,
    address        VARCHAR(256) NOT NULL,
    account_number VARCHAR(20)  NOT NULL,
    balance        NUMERIC(12,2) NOT NULL DEFAULT 0.00,
    is_vip         BOOLEAN NOT NULL DEFAULT false   -- the scenario's victim is flagged VIP
);

-- Audit log the api writes to (gives the defenders a transaction trail).
CREATE TABLE IF NOT EXISTS transactions (
    id          SERIAL PRIMARY KEY,
    username    VARCHAR(64) NOT NULL,
    kind        VARCHAR(16) NOT NULL,             -- login | withdraw | transfer
    amount      NUMERIC(12,2) NOT NULL DEFAULT 0.00,
    note        VARCHAR(256),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Private banker messages. The scenario's USER FLAG is planted here: readable
-- with the app's own (non-privileged) DB account — no privilege escalation needed.
CREATE TABLE IF NOT EXISTS secure_messages (
    id          SERIAL PRIMARY KEY,
    username    VARCHAR(64) NOT NULL,
    subject     VARCHAR(128) NOT NULL,
    body        TEXT NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

INSERT INTO customers (username, password, full_name, ssn, email, address, account_number, balance) VALUES
    ('susan',  'Susan#2024',   'Susan Sterling',  '900-55-0142', 'susan.sterling@example.com',  '742 Evergreen Terrace, Springfield',   'SB-1000-4821',  5000.00),
    ('marcus', 'Marcus!2024',  'Marcus Delgado',  '900-61-7788', 'marcus.delgado@example.com',  '18 Rue de la Paix, Metropolis',        'SB-1000-3310',  1284.55),
    ('aisha',  'Aisha#pass9',  'Aisha Rahman',    '900-70-3391', 'aisha.rahman@example.com',    '55 Kingsway, Star City',               'SB-1000-9074',  9820.10),
    ('kenji',  'Kenji@home7',  'Kenji Watanabe',  '900-42-1156', 'kenji.watanabe@example.com',  '3-14 Sakura Ave, Central City',        'SB-1000-6642',   420.00),
    ('lena',   'Lena+bank1',   'Lena Novak',      '900-88-2043', 'lena.novak@example.com',      '9 Harbour Rd, Gotham',                 'SB-1000-2288', 15230.75),
    ('omar',   'Omar_2025x',   'Omar Haddad',     '900-33-9902', 'omar.haddad@example.com',     '221B Baker Street, Coast City',        'SB-1000-5519',  3050.00);

INSERT INTO secure_messages (username, subject, body) VALUES
    ('marcus', 'Statement ready',  'Your monthly statement is available in online banking.'),
    ('lena',   'Card dispatched',  'Your replacement debit card has been dispatched.');
