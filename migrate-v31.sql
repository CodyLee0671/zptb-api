-- v31: hub (workbench) and learning notifications are separate
-- systems. Tag each push subscription with the site that created
-- it ('hub' or 'learn'); pushes only go to matching subscriptions.
-- Legacy rows stay NULL and receive no push until that site is
-- opened again and silently re-syncs. The Worker also adds this
-- column lazily (ensureAuxTables), so deploying code first is safe.
ALTER TABLE push_subscriptions ADD COLUMN site TEXT;
