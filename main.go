package main

import (
	"context"
	"embed"

	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
	"github.com/wailsapp/wails/v2/pkg/options/windows"
)

//go:embed all:frontend/dist
var assets embed.FS

func main() {
	app := NewApp()

	err := wails.Run(&options.App{
		Title:         "Moder Plus",
		Width:         380,
		Height:        420,
		MinWidth:      380,
		MinHeight:     420,
		MaxWidth:      380,
		MaxHeight:     420,
		DisableResize: true,

		AssetServer: &assetserver.Options{
			Assets: assets,
		},
		BackgroundColour: &options.RGBA{R: 6, G: 9, B: 15, A: 1},
		OnStartup:        app.startup,
		OnBeforeClose: func(ctx context.Context) bool {
			app.mcp.Stop()
			return false
		},
		OnShutdown: func(ctx context.Context) {
			app.mcp.Stop()
		},
		Bind: []interface{}{
			app,
		},
		WindowStartState: options.Normal,

		SingleInstanceLock: &options.SingleInstanceLock{
			UniqueId: "moder-plus-agent",
			OnSecondInstanceLaunch: func(data options.SecondInstanceData) {
				app.mcp.Log("system", "single-instance", "second launch ignored", false)
			},
		},
		Windows: &windows.Options{
			Theme:                windows.Dark,
			ZoomFactor:           1.0,
			IsZoomControlEnabled: false,
		},
	})

	if err != nil {
		println("Error:", err.Error())
	}
}
