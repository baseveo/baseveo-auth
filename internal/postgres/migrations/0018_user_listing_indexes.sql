-- The orders of GET /admin/users, each read backwards for the opposite one. Softly deleted
-- users are never listed.
CREATE INDEX users_listed_created_at_idx ON auth.users (created_at DESC, id) WHERE deleted_at IS NULL;
CREATE INDEX users_listed_last_sign_in_at_idx ON auth.users (last_sign_in_at DESC NULLS LAST, id) WHERE deleted_at IS NULL;
CREATE INDEX users_listed_email_idx ON auth.users (email, id) WHERE deleted_at IS NULL;
