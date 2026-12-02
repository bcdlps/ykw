-- name: RefreshTokenCreate :exec
insert into refresh_token (
    realm,
    app_id,
    user_id,
    session_id,
    jti,
    identity,
    expires_at,
    created_at
) values (
    sqlc.arg(realm),
    sqlc.arg(app_id),
    sqlc.arg(user_id),
    sqlc.arg(session_id),
    sqlc.arg(jti),
    sqlc.arg(identity),
    sqlc.arg(expires_at),
    sqlc.arg(created_at)
);

-- name: RefreshTokenGetByID :one
select
    id,
    realm,
    app_id,
    user_id,
    session_id,
    jti,
    identity,
    expires_at,
    used_at,
    revoked_at,
    created_at
from refresh_token
where id = sqlc.arg(id);

-- name: RefreshTokenGetByIdentity :one
select
    id,
    realm,
    app_id,
    user_id,
    session_id,
    jti,
    identity,
    expires_at,
    used_at,
    revoked_at,
    created_at
from refresh_token
where identity = sqlc.arg(identity);

-- name: RefreshTokenGetByJTI :one
select
    id,
    realm,
    app_id,
    user_id,
    session_id,
    jti,
    identity,
    expires_at,
    used_at,
    revoked_at,
    created_at
from refresh_token
where jti = sqlc.arg(jti);

-- name: RefreshTokenMarkUsed :execrows
update refresh_token
set used_at = sqlc.arg(used_at)
where
    id = sqlc.arg(id)
    and used_at is null
    and revoked_at is null
    and expires_at > sqlc.arg(now);

-- name: RefreshTokenRevokeByID :exec
update refresh_token
set revoked_at = sqlc.arg(revoked_at)
where
    id = sqlc.arg(id)
    and revoked_at is null;

-- name: RefreshTokenRevokeBySession :exec
update refresh_token
set revoked_at = sqlc.arg(revoked_at)
where
    session_id = sqlc.arg(session_id)
    and revoked_at is null;

-- name: RefreshTokenRevokeByUserRealmApp :exec
update refresh_token
set revoked_at = sqlc.arg(revoked_at)
where
    user_id = sqlc.arg(user_id)
    and realm = sqlc.arg(realm)
    and app_id = sqlc.arg(app_id)
    and revoked_at is null;

-- name: RefreshTokenRevokeByApp :exec
update refresh_token
set revoked_at = sqlc.arg(revoked_at)
where
    app_id = sqlc.arg(app_id)
    and revoked_at is null;

-- name: RefreshTokenRevokeAllByUser :exec
update refresh_token
set revoked_at = sqlc.arg(revoked_at)
where
    user_id = sqlc.arg(user_id)
    and revoked_at is null;

-- name: RefreshTokenDeleteExpiredOrRevoked :exec
delete from refresh_token
where
    expires_at <= sqlc.arg(expired_before)
    or (revoked_at is not null and revoked_at <= sqlc.arg(revoked_before));
