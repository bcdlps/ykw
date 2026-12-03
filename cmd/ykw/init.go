package main

import (
	"fmt"

	"bcdlps/ykw/internal/bootstrap"
	"bcdlps/ykw/internal/bootstrap/data"
)

func runInit(adminUser, adminEmail string) error {
	if err := bootstrap.SetupCmd(); err != nil {
		return fmt.Errorf("setup cmd: %w", err)
	}
	defer bootstrap.ReleaseCmd()

	tx := bootstrap.CmdTxManager()
	opts := data.InitOptions{
		AdminUsername: adminUser,
		AdminEmail:    adminEmail,
	}
	if err := data.InitDataWithOptions(tx, opts); err != nil {
		return fmt.Errorf("init data: %w", err)
	}

	return nil
}
