-- Fake production backup for the Warden demo.
CREATE TABLE users (id SERIAL PRIMARY KEY, email TEXT);
INSERT INTO users (email) VALUES ('nobody@example.net');
