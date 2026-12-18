-- v27 warehouse item-level delete requests (also added lazily by the Worker)
-- One goods row from Warehouse Goods Lookup can be deleted on its own:
-- the request carries the item code/id/name, approval (approve.delete)
-- removes that goods from every warehouse session holding it.
ALTER TABLE delete_requests ADD COLUMN item_code TEXT;
ALTER TABLE delete_requests ADD COLUMN item_id TEXT;
ALTER TABLE delete_requests ADD COLUMN item_name TEXT;
