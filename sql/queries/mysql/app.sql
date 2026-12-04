-- name: AppCreate :execlastid
insert into app (
    client_id,
    client_secret_hash,
    name,
    type,
    status,
    redirect_uris,
    created_at,
    updated_at
) values (
    sqlc.arg(client_id),
    sqlc.arg(client_secret_hash),
    sqlc.arg(name),
    sqlc.arg(type),
    sqlc.arg(status),
    sqlc.arg(redirect_uris),
    sqlc.arg(created_at),
    sqlc.arg(updated_at)
);

-- name: AppGet :one
select
    id,
    client_id,
    client_secret_hash,
    name,
    type,
    status,
    redirect_uris,
    created_at,
    updated_at
from app
where
    id = sqlc.arg(id)
    and deleted_at is null;

-- name: AppGetByClientID :one
select
    id,
    client_id,
    client_secret_hash,
    name,
    type,
    status,
    redirect_uris,
    created_at,
    updated_at
from app
where
    client_id = sqlc.arg(client_id)
    and deleted_at is null;

-- name: AppCheckDuplicate :one
select exists(
    select 1
    from app
    where
        client_id = sqlc.arg(client_id)
        and id <> sqlc.arg(exclude_id)
) as exists_flag;

-- name: AppList :many
select
    id,
    client_id,
    name,
    type,
    status,
    redirect_uris,
    created_at,
    updated_at
from app
where deleted_at is null
order by id desc
limit ? offset ?;

-- name: AppCount :one
select count(*)
from app
where deleted_at is null;

-- name: AppUpdate :exec
update app
set
    name = sqlc.arg(name),
    type = sqlc.arg(type),
    status = sqlc.arg(status),
    redirect_uris = sqlc.arg(redirect_uris),
    updated_at = sqlc.arg(updated_at)
where
    id = sqlc.arg(id)
    and deleted_at is null;

-- name: AppUpdateStatus :exec
update app
set
    status = sqlc.arg(status),
    updated_at = sqlc.arg(updated_at)
where
    id = sqlc.arg(id)
    and deleted_at is null;

-- name: AppUpdateSecret :exec
update app
set
    client_secret_hash = sqlc.arg(client_secret_hash),
    updated_at = sqlc.arg(updated_at)
where
    id = sqlc.arg(id)
    and deleted_at is null;

-- name: AppSoftDelete :exec
update app
set
    deleted_at = sqlc.arg(deleted_at),
    updated_at = sqlc.arg(updated_at)
where
    id = sqlc.arg(id)
    and deleted_at is null;
