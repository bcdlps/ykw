-- name: SessionCreate :execlastid
insert into session (
    realm,
    app_id,
    user_id,
    identity,
    auth_method,
    ip,
    user_agent,
    last_active_at,
    expires_at,
    created_at,
    updated_at
) values (
    sqlc.arg(realm),
    sqlc.arg(app_id),
    sqlc.arg(user_id),
    sqlc.arg(identity),
    sqlc.arg(auth_method),
    sqlc.arg(ip),
    sqlc.arg(user_agent),
    sqlc.arg(last_active_at),
    sqlc.arg(expires_at),
    sqlc.arg(created_at),
    sqlc.arg(updated_at)
);

-- name: SessionGetByID :one
select
    id,
    realm,
    app_id,
    user_id,
    identity,
    auth_method,
    ip,
    user_agent,
    last_active_at,
    expires_at,
    revoked_at,
    created_at,
    updated_at
from session
where id = sqlc.arg(id);

-- name: SessionGetByIdentity :one
select
    id,
    realm,
    app_id,
    user_id,
    identity,
    auth_method,
    ip,
    user_agent,
    last_active_at,
    expires_at,
    revoked_at,
    created_at,
    updated_at
from session
where identity = sqlc.arg(identity);

-- name: SessionGetActiveByUserRealmApp :one
select
    id,
    realm,
    app_id,
    user_id,
    identity,
    auth_method,
    ip,
    user_agent,
    last_active_at,
    expires_at,
    revoked_at,
    created_at,
    updated_at
from session
where
    user_id = sqlc.arg(user_id)
    and realm = sqlc.arg(realm)
    and app_id = sqlc.arg(app_id)
    and revoked_at is null
    and expires_at > sqlc.arg(now)
order by id desc
limit 1;

-- name: SessionListByUserRealm :many
select
    id,
    realm,
    app_id,
    user_id,
    identity,
    auth_method,
    ip,
    user_agent,
    last_active_at,
    expires_at,
    revoked_at,
    created_at,
    updated_at
from session
where
    user_id = sqlc.arg(user_id)
    and realm = sqlc.arg(realm)
    and revoked_at is null
    and expires_at > sqlc.arg(now)
order by id desc;

-- name: SessionTouch :exec
update session
set
    last_active_at = sqlc.arg(last_active_at),
    updated_at = sqlc.arg(updated_at)
where
    identity = sqlc.arg(identity)
    and revoked_at is null;

-- name: SessionRevokeByID :exec
update session
set
    revoked_at = sqlc.arg(revoked_at),
    updated_at = sqlc.arg(updated_at)
where
    id = sqlc.arg(id)
    and revoked_at is null;

-- name: SessionRevokeByIdentity :exec
update session
set
    revoked_at = sqlc.arg(revoked_at),
    updated_at = sqlc.arg(updated_at)
where
    identity = sqlc.arg(identity)
    and revoked_at is null;

-- name: SessionRevokeByUserRealmApp :exec
update session
set
    revoked_at = sqlc.arg(revoked_at),
    updated_at = sqlc.arg(updated_at)
where
    user_id = sqlc.arg(user_id)
    and realm = sqlc.arg(realm)
    and app_id = sqlc.arg(app_id)
    and revoked_at is null;

-- name: SessionRevokeByApp :exec
update session
set
    revoked_at = sqlc.arg(revoked_at),
    updated_at = sqlc.arg(updated_at)
where
    app_id = sqlc.arg(app_id)
    and revoked_at is null;

-- name: SessionRevokeAllByUser :exec
update session
set
    revoked_at = sqlc.arg(revoked_at),
    updated_at = sqlc.arg(updated_at)
where
    user_id = sqlc.arg(user_id)
    and revoked_at is null;

-- name: SessionDeleteExpiredOrRevoked :exec
delete from session
where
    expires_at <= sqlc.arg(expired_before)
    or (revoked_at is not null and revoked_at <= sqlc.arg(revoked_before));
