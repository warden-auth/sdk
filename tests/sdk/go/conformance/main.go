// Command conformance checks sdk/PROTOCOL.md §3-4 against tests/sdk/run_conformance.py's mock server.
package main

import (
	"bufio"
	"fmt"
	"os"
	"strings"

	"warden"
)

func main() {
	url, publicKey := os.Getenv("WARDEN_CONF_URL"), os.Getenv("WARDEN_CONF_PUBLIC_KEY")
	f, err := os.Open(os.Getenv("WARDEN_CONF_CASES"))
	if err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
	defer f.Close()

	var failures []string
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		name, expect := fields[0], fields[1]

		app, err := warden.New(name, publicKey, "1.0", url)
		if err != nil {
			failures = append(failures, name+": "+err.Error())
			continue
		}
		app.HWID = "conformance-hwid"
		err = app.Init()
		ok, message := err == nil, ""
		if err != nil {
			message = err.Error()
			if _, isWarden := warden.AsError(err); !isWarden {
				failures = append(failures, fmt.Sprintf("%s: returned %T instead of *warden.Error", name, err))
			}
		}

		switch {
		case expect == "ok":
			if !ok || app.SessionID != "conformance-session" {
				failures = append(failures, fmt.Sprintf("%s: expected success, got %q", name, message))
			}
		case ok:
			failures = append(failures, fmt.Sprintf("%s: accepted, expected rejection (%s)", name, expect))
		case expect != "error" && !strings.Contains(strings.ToLower(message), strings.ToLower(expect)):
			failures = append(failures, fmt.Sprintf("%s: message %q should mention %q", name, message, expect))
		case app.SessionID != "":
			failures = append(failures, name+": rejected response still set a session")
		}
	}

	if len(failures) > 0 {
		fmt.Println(strings.Join(failures, "\n"))
		os.Exit(1)
	}
	fmt.Println("CONFORMANCE OK")
}
