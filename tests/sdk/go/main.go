package main

import (
	"encoding/hex"
	"fmt"
	"os"
	"strings"

	"warden"
)

func step(n int, ok bool, what string) {
	if ok {
		return
	}
	fmt.Printf("step %d failed: %s\n", n, what)
	os.Exit(1)
}

func must(err error) {
	if err != nil {
		fmt.Println("unexpected error:", err)
		os.Exit(1)
	}
}

func main() {
	appID, publicKey, apiURL, key := os.Getenv("WARDEN_APP_ID"), os.Getenv("WARDEN_PUBLIC_KEY"), os.Getenv("WARDEN_API_URL"), os.Getenv("WARDEN_KEY")

	bad, err := warden.New(appID, strings.Repeat("11", 32), "1.0", apiURL)
	must(err)
	err = bad.Init()
	step(1, err != nil && strings.Contains(strings.ToLower(err.Error()), "signature"), fmt.Sprint(err))

	app, err := warden.New(appID, publicKey, "1.0", apiURL)
	must(err)
	app.HWID = "smoke-hwid-machine-a"
	must(app.Init())
	step(2, app.SessionID != "", "no session")
	user, err := app.License(key)
	must(err)
	step(3, user.Username == key, "username")
	motd, err := app.Var("motd")
	must(err)
	step(4, motd == "hello world", "motd")
	must(app.SetVar("smoke", "42"))
	v, err := app.GetVar("smoke")
	must(err)
	step(5, v == "42", "getvar")
	step(6, app.Check(), "check")

	data, err := app.File(os.Getenv("WARDEN_FILE_ID"))
	must(err)
	step(9, hex.EncodeToString(data) == os.Getenv("WARDEN_FILE_HEX"), "file contents")
	hook, err := app.Webhook("site", "nuget/index.json", "", "")
	must(err)
	step(10, strings.Contains(hook, "PackageBaseAddress"), "webhook")
	tag := os.Getenv("WARDEN_CHAT_TAG")
	must(app.ChatSend("general", tag))
	msgs, err := app.ChatGet("general")
	must(err)
	found := false
	for _, m := range msgs {
		found = found || m.Message == tag
	}
	step(11, found, "chat")
	must(app.Log("smoke log " + tag))
	step(12, true, "log")
	online, err := app.FetchOnline()
	must(err)
	listed := false
	for _, name := range online {
		listed = listed || name == key
	}
	step(13, listed, "fetch online")
	stats, err := app.FetchStats()
	must(err)
	step(14, stats.NumKeys >= 1, "fetch stats")
	step(15, !app.CheckBlacklist(), "check blacklist")
	action, _, err := app.Tamper("hook", "smoke")
	must(err)
	step(16, action == "continue", "tamper")

	other, err := warden.New(appID, publicKey, "1.0", apiURL)
	must(err)
	other.HWID = "smoke-hwid-machine-b"
	must(other.Init())
	_, err = other.License(key)
	e, ok := warden.AsError(err)
	step(7, ok && (strings.Contains(e.Message, "another machine") || strings.Contains(strings.ToLower(e.Message), "mismatch")), fmt.Sprint(err))

	must(app.Logout())
	step(8, app.SessionID == "", "logout")
	fmt.Println("SMOKE OK")
}
