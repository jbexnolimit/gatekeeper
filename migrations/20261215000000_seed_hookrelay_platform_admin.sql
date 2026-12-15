-- Reserved platform-level permission for HookRelay.
-- Ordinary RBAC endpoints must not grant or remove this permission.
INSERT INTO permissions (key, description)
VALUES (
    'hookrelay.platform_admin',
    'Manage HookRelay platform administration'
)
ON CONFLICT (key) DO UPDATE
SET description = COALESCE(
    permissions.description,
    EXCLUDED.description
);
