-- name: KeypairCreate :exec
insert into keypair (
    app_id,
    kid,
    algorithm,
    public_key,
    private_key,
    status,
    activated_at,
    created_at,
    updated_at
) values (
    sqlc.arg(app_id),
    sqlc.arg(kid),
    sqlc.arg(algorithm),
    sqlc.arg(public_key),
    sqlc.arg(private_key),
    sqlc.arg(status),
    sqlc.arg(activated_at),
    sqlc.arg(created_at),
    sqlc.arg(updated_at)
);

-- name: KeypairGetByID :one
select
    id,
    app_id,
    kid,
    algorithm,
    public_key,
    private_key,
    status,
    activated_at,
    retired_at,
    created_at,
    updated_at
from keypair
where id = sqlc.arg(id);

-- name: KeypairGetByKID :one
select
    id,
    app_id,
    kid,
    algorithm,
    public_key,
    private_key,
    status,
    activated_at,
    retired_at,
    created_at,
    updated_at
from keypair
where kid = sqlc.arg(kid);

-- name: KeypairGetActiveByApp :one
select
    id,
    app_id,
    kid,
    algorithm,
    public_key,
    private_key,
    status,
    activated_at,
    retired_at,
    created_at,
    updated_at
from keypair
where
    app_id = sqlc.arg(app_id)
    and status = sqlc.arg(active_status)
order by activated_at desc, id desc
limit 1;

-- name: KeypairExistsActiveByApp :one
select exists(
    select 1
    from keypair
    where
        app_id = sqlc.arg(app_id)
        and status = sqlc.arg(active_status)
) as exists_flag;

-- name: KeypairCount :one
select count(*)
from keypair;

-- name: KeypairCountByAppStatus :one
select count(*)
from keypair
where
    app_id = sqlc.arg(app_id)
    and status = sqlc.arg(status);

-- name: KeypairList :many
select
    id,
    app_id,
    kid,
    algorithm,
    public_key,
    status,
    activated_at,
    retired_at,
    created_at,
    updated_at
from keypair
order by id desc
limit ? offset ?;

-- name: KeypairListByApp :many
select
    id,
    app_id,
    kid,
    algorithm,
    public_key,
    status,
    activated_at,
    retired_at,
    created_at,
    updated_at
from keypair
where app_id = sqlc.arg(app_id)
order by id desc;

-- name: KeypairListActiveOrGrace :many
select
    id,
    app_id,
    kid,
    algorithm,
    public_key,
    status,
    activated_at,
    retired_at
from keypair
where
    app_id in (0, sqlc.arg(app_id))
    and (
        status = sqlc.arg(active_status)
        or (
            status = sqlc.arg(grace_status)
            and (retired_at is null or retired_at > sqlc.arg(now))
        )
    );

-- name: KeypairTransitionStatusByApp :exec
update keypair
set
    status = sqlc.arg(to_status),
    retired_at = sqlc.arg(retired_at),
    updated_at = sqlc.arg(updated_at)
where
    app_id = sqlc.arg(app_id)
    and status = sqlc.arg(from_status);

-- name: KeypairUpdateStatus :exec
update keypair
set
    status = sqlc.arg(status),
    retired_at = sqlc.arg(retired_at),
    updated_at = sqlc.arg(updated_at)
where id = sqlc.arg(id);

-- name: KeypairRetire :exec
update keypair
set
    status = sqlc.arg(retired_status),
    retired_at = sqlc.arg(retired_at),
    updated_at = sqlc.arg(updated_at)
where
    id = sqlc.arg(id)
    and status <> sqlc.arg(retired_status);
