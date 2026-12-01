INSERT INTO permissions (key, description)
VALUES
    ('orders.read', 'View orders'),
    ('orders.create', 'Create orders'),
    ('payments.read', 'View payments'),
    ('payments.import', 'Import payments'),
    ('reconciliation.read', 'View reconciliation runs'),
    ('reconciliation.execute', 'Execute reconciliation'),
    ('discrepancies.read', 'View discrepancies'),
    ('discrepancies.resolve', 'Resolve discrepancies'),
    ('reports.read', 'View reconciliation reports')
ON CONFLICT (key) DO NOTHING;
