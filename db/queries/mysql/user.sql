-- name: UserGet :one
select
    id,
    uuid,
    username,
    email,
    password_hash,
    status,
    is_admin,
    last_login_at,
    created_at,
    updated_at
from user
where
    id = sqlc.arg(id)
    and deleted_at is null;
