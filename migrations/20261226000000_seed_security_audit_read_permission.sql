INSERT INTO permissions (key, description)
VALUES ('security_audit.read', 'Read security audit events')
ON CONFLICT (key) DO NOTHING;
