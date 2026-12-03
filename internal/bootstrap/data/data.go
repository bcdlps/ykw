package data

import (
	"fmt"

	"bcdlps/ykw/internal/db"
)

type InitOptions struct {
	AdminUsername string
	AdminEmail    string
	AdminPassword string
	SiteName      string
}

func InitData(tx *db.TxManager) error {
	return InitDataWithOptions(tx, InitOptions{})
}

func InitDataWithOptions(tx *db.TxManager, opts InitOptions) error {
	if err := initUserAdmin(tx, opts); err != nil {
		return fmt.Errorf("init user admin: %w", err)
	}
	return nil
}
