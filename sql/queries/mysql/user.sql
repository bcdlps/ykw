-- name: UserCreate :exec
insert into user (
    uuid,
    username,
    email,
    password_hash,
    status,
    is_admin,
    created_at,
    updated_at
) values (
    sqlc.arg(uuid),
    sqlc.arg(username),
    sqlc.arg(email),
    sqlc.arg(password_hash),
    sqlc.arg(status),
    sqlc.arg(is_admin),
    sqlc.arg(created_at),
    sqlc.arg(updated_at)
);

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

-- name: UserGetByName :one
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
    username = sqlc.arg(username)
    and deleted_at is null;

-- name: UserGetByEmail :one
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
    email = sqlc.arg(email)
    and deleted_at is null;

-- name: UserGetByUUID :one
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
    uuid = sqlc.arg(uuid)
    and deleted_at is null;

-- name: UserExistsByName :one
select exists(
    select 1
    from user
    where
        username = sqlc.arg(username)
        and id <> sqlc.arg(exclude_id)
) as exists_flag;

-- name: UserExistsByEmail :one
select exists(
    select 1
    from user
    where
        email = sqlc.arg(email)
        and id <> sqlc.arg(exclude_id)
) as exists_flag;

-- name: UserCheckDuplicate :one
select exists(
    select 1
    from user
    where
        (
            username = sqlc.arg(username)
            or email = sqlc.arg(email)
        )
        and id <> sqlc.arg(exclude_id)
) as exists_flag;

-- name: UserList :many
select
    id,
    uuid,
    username,
    email,
    status,
    is_admin,
    last_login_at,
    created_at,
    updated_at
from user
where deleted_at is null
order by id desc
limit ? offset ?;

-- name: UserCount :one
select count(*)
from user
where deleted_at is null;

-- name: UserUpdateLastLogin :exec
update user
set
    last_login_at = sqlc.arg(last_login_at),
    updated_at = sqlc.arg(updated_at)
where
    id = sqlc.arg(id)
    and deleted_at is null;

-- name: UserUpdatePassword :exec
update user
set
    password_hash = sqlc.arg(password_hash),
    updated_at = sqlc.arg(updated_at)
where
    id = sqlc.arg(id)
    and deleted_at is null;

-- name: UserUpdateStatus :exec
update user
set
    status = sqlc.arg(status),
    updated_at = sqlc.arg(updated_at)
where
    id = sqlc.arg(id)
    and deleted_at is null;

-- name: UserSoftDelete :exec
update user
set
    deleted_at = sqlc.arg(deleted_at),
    updated_at = sqlc.arg(updated_at)
where
    id = sqlc.arg(id)
    and deleted_at is null;
