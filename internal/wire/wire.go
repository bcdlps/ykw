//go:build wireinject
// +build wireinject

package wire

import (
	"database/sql"
	"fmt"

	"bcdlps/ykw/internal/conf"
	"bcdlps/ykw/internal/db"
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
}

var appProviderSet = wire.NewSet(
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

func initMySQLApp(sqlDB *sql.DB, txManager *db.TxManager) (*App, error) {
	wire.Build(appProviderSet, mysqlProviderSet)
	return nil, nil
}

func InitApp(driverType string, sqlDB *sql.DB, txManager *db.TxManager) (*App, error) {
	switch driverType {
	case conf.DBDriverMySQL:
		return initMySQLApp(sqlDB, txManager)
	default:
		return nil, fmt.Errorf("unsupported db driver: %s", driverType)
	}
}
