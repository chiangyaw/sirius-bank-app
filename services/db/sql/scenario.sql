-- Sirius Bank — apply one randomized scenario on top of seed.sql.
-- Shared by every platform. Run as the database superuser with psql variables:
--
--   psql -v ON_ERROR_STOP=1 -d siriusbank \
--        -v app_user=... -v app_password=... \
--        -v victim_user=... -v victim_password=... -v victim_balance=... \
--        -v flag_user=... -f scenario.sql
--
-- The app gets a LEAST-PRIVILEGE login role (not a superuser). Only the
-- superuser can run COPY ... FROM PROGRAM, so getting code execution on the
-- database host (the lateral-movement step and the DB flag) requires the
-- superuser password, which only root/SYSTEM on the app server can read.

\set ON_ERROR_STOP on

CREATE ROLE :"app_user" LOGIN PASSWORD :'app_password'
    NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION;

GRANT CONNECT ON DATABASE siriusbank TO :"app_user";
GRANT USAGE ON SCHEMA public TO :"app_user";
GRANT SELECT, INSERT, UPDATE ON customers, transactions, secure_messages TO :"app_user";
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO :"app_user";

-- The VIP victim: randomized password + balance.
UPDATE customers
   SET password = :'victim_password', balance = :'victim_balance', is_vip = true
 WHERE username = :'victim_user';

-- USER FLAG: readable by the app account (no privilege escalation needed).
INSERT INTO secure_messages (username, subject, body)
VALUES (:'victim_user', 'Your private banker',
        'Welcome to Sirius Private. Your banker verification code is ' || :'flag_user');

INSERT INTO transactions (username, kind, amount, note)
VALUES (:'victim_user', 'login', 0.00, 'initial account setup');
