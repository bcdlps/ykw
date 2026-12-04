//go:build wireinject
// +build wireinject

package wire

import (
	"database/sql"
	"fmt"

	"bcdlps/ykw/internal/conf"
	"bcdlps/ykw/internal/db"
	"bcdlps/ykw/internal/jwt"
	"bcdlps/ykw/internal/repository/mysql"
	"bcdlps/ykw/internal/service"
	"bcdlps/ykw/internal/transport/http/handler"

	"github.com/google/wire"
)

type App struct {
	Health       *handler.HealthHandler
	User         *handler.UserHandler
	App          *handler.AppHandler
	Keypair      *handler.KeypairHandler
	Session      *handler.SessionHandler
	RefreshToken *handler.RefreshTokenHandler

	HMACManager *jwt.HMACSinger

	SessionService *service.SessionService
}

func provideAsymmetricJWT(keyProvider jwt.KeyProvider) *jwt.AsymmetricSinger {
	cfg := conf.Get().JWT
	return jwt.NewAsymmetricSinger(
		keyProvider,
		jwt.WithIssuer(cfg.Issuer),
		jwt.WithAudience(cfg.Audience),
		jwt.WithLeeway(cfg.Leeway),
		jwt.WithAccessTokenTTL(cfg.AccessTokenTTL),
		jwt.WithFingerprintSecret(cfg.FingerprintSecret),
		jwt.WithEnforceFingerprint(cfg.EnforceFingerprint),
	)
}

func provideHMACJWT() *jwt.HMACSinger {
	cfg := conf.Get().JWT
	return jwt.NewHMACSinger(
		jwt.WithHMACSigningSecret(cfg.SigningSecret),
		jwt.WithHMACVerifySecrets(cfg.SigningSecret),
		jwt.WithHMACIssuer(cfg.Issuer),
		jwt.WithHMACAudience(cfg.Audience),
		jwt.WithHMACLeeway(cfg.Leeway),
		jwt.WithHMACAccessTokenTTL(cfg.AccessTokenTTL),
		jwt.WithHMACFingerprintSecret(cfg.FingerprintSecret),
		jwt.WithHMACEnforceFingerprint(cfg.EnforceFingerprint),
	)
}

var jwtProviderSet = wire.NewSet(
	provideHMACJWT,
	wire.Bind(new(service.HMACJWTSinger), new(*jwt.HMACSinger)),
)

var appProviderSet = wire.NewSet(
	jwtProviderSet,

	handler.NewHealthHandler,

	handler.NewUserHandler,
	service.NewUserService,

	handler.NewAppHandler,
	service.NewAppService,

	handler.NewKeypairHandler,
	service.NewKeypairService,

	handler.NewSessionHandler,
	service.NewSessionService,

	handler.NewRefreshTokenHandler,
	service.NewRefreshTokenService,

	wire.Struct(new(App), "*"),
)

var mysqlProviderSet = wire.NewSet(
	mysql.NewUserRepository,
	wire.Bind(new(service.UserRepository), new(*mysql.UserRepository)),

	mysql.NewKeypairRepository,
	wire.Bind(new(service.KeypairRepository), new(*mysql.KeypairRepository)),

	mysql.NewSessionRepository,
	wire.Bind(new(service.SessionRepository), new(*mysql.SessionRepository)),

	mysql.NewRefreshTokenRepository,
	wire.Bind(new(service.RefreshTokenRepository), new(*mysql.RefreshTokenRepository)),

	mysql.NewAppRepository,
	wire.Bind(new(service.AppRepository), new(*mysql.AppRepository)),
)

func initMySQLApp(db *sql.DB, txManager *db.TxManager) (*App, error) {
	wire.Build(appProviderSet, mysqlProviderSet)
	return nil, nil
}

func InitApp(driverType string, db *sql.DB, txManager *db.TxManager) (*App, error) {
	switch driverType {
	case conf.DBDriverMySQL:
		return initMySQLApp(db, txManager)
	default:
		return nil, fmt.Errorf("unsupported db driver: %s", driverType)
	}
}
