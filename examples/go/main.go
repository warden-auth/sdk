// Warden Go example.
//  1. Fill in the block below from the Warden dashboard
//     (Dashboard -> your app -> Overview -> Credentials card: Application ID, Public key, API URL).
//  2. Run:  go run .
package main

import (
	"bufio"
	"fmt"
	"os"
	"strings"
	"time"

	"warden-example/warden"
)

// ---- Application credentials (replace with the values from your dashboard) ----
const (
	appID     = "YOUR_APP_ID"
	publicKey = "YOUR_PUBLIC_KEY"
	version   = "1.0"
	apiURL    = "https://wardenauth.dev/api/v1"
)

// -------------------------------------------------------------------------------

var in = bufio.NewReader(os.Stdin)

func ask(prompt string) string {
	fmt.Print(prompt)
	line, _ := in.ReadString('\n')
	return strings.TrimSpace(line)
}

func fmtTime(ts int64) string {
	if ts <= 0 {
		return "never"
	}
	return time.Unix(ts, 0).Format("2006-01-02 15:04")
}

func main() {
	if err := run(); err != nil {
		fmt.Println("\nError:", err)
	}
	fmt.Println("\nPress Enter to exit...")
	in.ReadString('\n')
}

func run() error {
	app, err := warden.New(appID, publicKey, version, apiURL)
	if err != nil {
		return err
	}

	fmt.Println("Connecting...")
	if err := app.Init(); err != nil {
		return err
	}
	fmt.Print("Connected.\n\n")

	fmt.Println("[1] Login")
	fmt.Println("[2] Register")
	fmt.Println("[3] Upgrade (add a key to an account)")
	fmt.Println("[4] License key only")
	switch ask("\nChoose an option: ") {
	case "1":
		_, err = app.Login(ask("Username: "), ask("Password: "))
	case "2":
		_, err = app.Register(ask("Username: "), ask("Password: "), ask("License key: "), "")
	case "3":
		if err := app.Upgrade(ask("Username: "), ask("License key: ")); err != nil {
			return err
		}
		fmt.Println("Upgraded. Log in to use the new subscription.")
		return nil
	case "4":
		_, err = app.License(ask("License key: "))
	default:
		fmt.Println("Unknown option.")
		return nil
	}
	if err != nil {
		return err
	}

	user := app.User
	fmt.Println("\nLogged in as", user.Username)
	fmt.Println("  IP address:  ", user.IP)
	fmt.Println("  Created:     ", fmtTime(user.CreateDate))
	fmt.Println("  Last login:  ", fmtTime(user.LastLogin))
	fmt.Println("  Subscriptions:")
	for _, sub := range user.Subscriptions {
		fmt.Printf("    - %s (level %d), expires %s\n", sub.Name, sub.Level, fmtTime(sub.Expiry))
	}

	// Your application code goes here. For example, read a server-side variable:
	//   motd, err := app.Var("motd")

	fmt.Println("\nSession valid:", app.Check())
	return nil
}
