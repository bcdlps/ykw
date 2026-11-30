//go:build wireinject
// +build wireinject

package wire

import (
	"bcdlps/ykw/internal/transport/http/handler"

	"github.com/google/wire"
)

type App struct {
	Health *handler.HealthHandler
}

var providerSet = wire.NewSet(
	handler.NewHealthHandler,
	wire.Struct(new(App), "*"),
)

func InitApp() *App {
	wire.Build(providerSet)
	return nil
}
