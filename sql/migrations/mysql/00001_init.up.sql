SET NAMES utf8mb4;
SET time_zone = '+00:00';

CREATE TABLE IF NOT EXISTS `user` (
    `id` bigint NOT NULL AUTO_INCREMENT,
    `uuid` binary(16) NOT NULL,
    `username` varchar(32) NOT NULL,
    `email` varchar(128) NOT NULL,
    `password_hash` varbinary(255) NOT NULL,
    `status` tinyint UNSIGNED NOT NULL DEFAULT 1,
    `is_admin` tinyint UNSIGNED NOT NULL DEFAULT 0,
    `last_login_at` datetime(3) DEFAULT NULL,
    `created_at` datetime(3) NOT NULL,
    `updated_at` datetime(3) NOT NULL,
    `deleted_at` datetime(3) DEFAULT NULL,
    PRIMARY KEY (`id`),
    UNIQUE KEY `uk_user_uuid` (`uuid`),
    UNIQUE KEY `uk_user_username` (`username`),
    UNIQUE KEY `uk_user_email` (`email`),
    KEY `idx_user_deleted_at` (`deleted_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci COMMENT='user';

CREATE TABLE IF NOT EXISTS `app` (
    `id` bigint NOT NULL AUTO_INCREMENT,
    `client_id` varchar(64) NOT NULL,
    `client_secret_hash` binary(32) DEFAULT NULL,
    `name` varchar(64) NOT NULL,
    `type` tinyint UNSIGNED NOT NULL DEFAULT 1,
    `status` tinyint UNSIGNED NOT NULL DEFAULT 1,
    `redirect_uris` json NOT NULL,
    `created_at` datetime(3) NOT NULL,
    `updated_at` datetime(3) NOT NULL,
    `deleted_at` datetime(3) DEFAULT NULL,
    PRIMARY KEY (`id`),
    UNIQUE KEY `uk_app_client_id` (`client_id`),
    KEY `idx_app_deleted_at` (`deleted_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci COMMENT='app';

CREATE TABLE IF NOT EXISTS `keypair` (
    `id` bigint NOT NULL AUTO_INCREMENT,
    `app_id` bigint NOT NULL DEFAULT 0,
    `kid` binary(16) NOT NULL,
    `algorithm` tinyint UNSIGNED NOT NULL,
    `public_key` text NOT NULL,
    `private_key` varbinary(2048) NOT NULL,
    `status` tinyint UNSIGNED NOT NULL DEFAULT 1,
    `activated_at` datetime(3) NOT NULL,
    `retired_at` datetime(3) DEFAULT NULL,
    `created_at` datetime(3) NOT NULL,
    `updated_at` datetime(3) NOT NULL,
    PRIMARY KEY (`id`),
    UNIQUE KEY `uk_keypair_kid` (`kid`),
    KEY `idx_keypair_app_status` (`app_id`, `status`),
    KEY `idx_keypair_retired_at` (`retired_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci COMMENT='keypair';

CREATE TABLE IF NOT EXISTS `session` (
    `id` bigint NOT NULL AUTO_INCREMENT,
    `realm` tinyint UNSIGNED NOT NULL,
    `app_id` bigint NOT NULL DEFAULT 0,
    `user_id` bigint NOT NULL,
    `identity` binary(16) NOT NULL,
    `auth_method` tinyint UNSIGNED NOT NULL,
    `ip` varchar(45) NOT NULL,
    `user_agent` varchar(512) NOT NULL,
    `last_active_at` datetime(3) DEFAULT NULL,
    `expires_at` datetime(3) NOT NULL,
    `revoked_at` datetime(3) DEFAULT NULL,
    `created_at` datetime(3) NOT NULL,
    `updated_at` datetime(3) NOT NULL,
    PRIMARY KEY (`id`),
    UNIQUE KEY `uk_session_identity` (`identity`),
    KEY `idx_session_user_realm_app` (`user_id`, `realm`, `app_id`),
    KEY `idx_session_expires_at` (`expires_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci COMMENT='session';

CREATE TABLE IF NOT EXISTS `refresh_token` (
    `id` bigint NOT NULL AUTO_INCREMENT,
    `realm` tinyint UNSIGNED NOT NULL,
    `app_id` bigint NOT NULL DEFAULT 0,
    `user_id` bigint NOT NULL,
    `session_id` bigint NOT NULL,
    `jti` binary(16) NOT NULL,
    `identity` binary(32) NOT NULL,
    `expires_at` datetime(3) NOT NULL,
    `used_at` datetime(3) DEFAULT NULL,
    `revoked_at` datetime(3) DEFAULT NULL,
    `created_at` datetime(3) NOT NULL,
    PRIMARY KEY (`id`),
    UNIQUE KEY `uk_refresh_token_jti` (`jti`),
    UNIQUE KEY `uk_refresh_token_identity` (`identity`),
    KEY `idx_refresh_token_session_id` (`session_id`),
    KEY `idx_refresh_token_user_realm_app` (`user_id`, `realm`, `app_id`),
    KEY `idx_refresh_token_expires_at` (`expires_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci COMMENT='refresh_token';
