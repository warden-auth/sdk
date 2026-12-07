// Package warden is the Warden Go SDK: a single file with no dependencies (Go 1.21+).
// Drop it into your module as warden/warden.go and import "<your module>/warden".
//
//	app, err := warden.New("YOUR_APP_ID", "YOUR_PUBLIC_KEY", "1.0", "https://wardenauth.dev/api/v1")
//	err = app.Init()
//	user, err := app.License(key)
//
// Every response is verified against your application's Ed25519 public key, and the nonce
// and timestamp are checked, so a fake or tampered auth server is rejected.
package warden

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"reflect"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// SDKVersion is the version of this SDK file.
const SDKVersion = "1.4.1"

// DefaultAPIURL is used when New is given an empty API URL.
const DefaultAPIURL = "https://wardenauth.dev/api/v1"

const maxClockSkew = 300 // seconds

// Error is returned for every failure. Response holds the server's reply when it rejected the request.
type Error struct {
	Message  string
	Response map[string]any
}

func (e *Error) Error() string { return e.Message }

func fail(format string, args ...any) error { return &Error{Message: fmt.Sprintf(format, args...)} }

type Subscription struct {
	Name     string
	Level    int
	Expiry   int64
	TimeLeft int64
}

type User struct {
	Username      string
	IP            string
	HWID          string
	CreateDate    int64
	LastLogin     int64 // 0 if never
	Subscriptions []Subscription
}

type AppInfo struct {
	NumUsers       int64
	NumOnlineUsers int64
	NumKeys        int64
	Version        string
}

type ChatMessage struct {
	Author    string
	Message   string
	Timestamp int64
}

// FileInfo describes a file without downloading it.
type FileInfo struct {
	Name string
	Size int64
	// SHA256 is the hex hash of the contents, from the signed response.
	SHA256 string
	// Version is when the file was last uploaded (ISO 8601); it changes when the file is updated.
	Version string
	// Release and Notes are the seller's release label (like "1.3") and its notes, when the file
	// was published as a release on the dashboard; empty otherwise.
	Release string
	Notes   string
	// CacheKey is a hex key, bound to this file version and machine, for keeping an encrypted
	// local copy. Only sessions allowed to download the file receive it.
	CacheKey string
}

// Client talks to one Warden application.
type Client struct {
	AppID   string
	Version string
	APIURL  string
	// HWID is the hashed machine id sent with auth calls. Set it before Init to override.
	HWID string
	// Headers are extra HTTP headers sent with every request.
	Headers map[string]string

	SessionID string
	User      *User
	AppInfo   AppInfo

	// Progress, if set, is called while File downloads a large file from its signed URL, with
	// the bytes received so far and the total (0 when the server doesn't say).
	Progress func(done, total int64)

	publicKey ed25519.PublicKey
	http      *http.Client
}

// New creates a client. publicKey is the hex Ed25519 key from the dashboard. An empty apiURL
// means DefaultAPIURL.
func New(appID, publicKey, version, apiURL string) (*Client, error) {
	if apiURL == "" {
		apiURL = DefaultAPIURL
	}
	key, err := hex.DecodeString(publicKey)
	if err != nil || len(key) != ed25519.PublicKeySize {
		return nil, fail("Invalid public key. Copy it from the Warden dashboard.")
	}
	return &Client{
		AppID:     appID,
		Version:   version,
		APIURL:    strings.TrimRight(apiURL, "/"),
		HWID:      HardwareID(),
		Headers:   map[string]string{},
		publicKey: key,
		http:      &http.Client{Timeout: 15 * time.Second},
	}, nil
}

// --- transport ---------------------------------------------------------------------

func (c *Client) request(kind string, kv ...string) (map[string]any, error) {
	nonceBytes := make([]byte, 16)
	if _, err := rand.Read(nonceBytes); err != nil {
		return nil, fail("Could not generate a nonce: %v", err)
	}
	nonce := hex.EncodeToString(nonceBytes)

	payload := map[string]string{"type": kind, "app_id": c.AppID, "nonce": nonce}
	if c.SessionID != "" && kind != "init" {
		payload["sessionid"] = c.SessionID
	}
	for i := 0; i+1 < len(kv); i += 2 {
		payload[kv[i]] = kv[i+1]
	}
	body, _ := json.Marshal(payload)

	req, err := http.NewRequest(http.MethodPost, c.APIURL, bytes.NewReader(body))
	if err != nil {
		return nil, fail("Invalid API URL: %v", err)
	}
	req.Header.Set("content-type", "application/json")
	for k, v := range c.Headers {
		req.Header.Set(k, v)
	}
	res, err := c.http.Do(req)
	if err != nil {
		return nil, fail("Could not reach the Warden server: %v", err)
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(res.Body)
	if err != nil {
		return nil, fail("Could not read the response: %v", err)
	}

	signature, timestamp := res.Header.Get("x-warden-signature"), res.Header.Get("x-warden-timestamp")
	if signature == "" || timestamp == "" {
		var m map[string]any
		if json.Unmarshal(raw, &m) == nil {
			if msg, ok := m["message"].(string); ok {
				return nil, fail("%s", msg)
			}
		}
		return nil, fail("Unexpected response (HTTP %d)", res.StatusCode)
	}

	sig, err := hex.DecodeString(signature)
	if err != nil || !ed25519.Verify(c.publicKey, append([]byte(timestamp+"."), raw...), sig) {
		return nil, fail("Response signature is invalid. The server may be spoofed.")
	}
	ts, _ := strconv.ParseInt(timestamp, 10, 64)
	if skew := time.Now().Unix() - ts; skew > maxClockSkew || skew < -maxClockSkew {
		return nil, fail("Response timestamp is outside the allowed window. Check your system clock.")
	}

	var data map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&data); err != nil {
		return nil, fail("Malformed response.")
	}
	if str(data, "nonce") != nonce {
		return nil, fail("Response nonce mismatch (possible replay).")
	}
	if ok, _ := data["success"].(bool); !ok {
		msg := str(data, "message")
		if msg == "" {
			msg = "Request failed"
		}
		return nil, &Error{Message: msg, Response: data}
	}
	return data, nil
}

func str(m map[string]any, key string) string {
	s, _ := m[key].(string)
	return s
}

func num(m map[string]any, key string) int64 {
	switch v := m[key].(type) {
	case json.Number:
		if n, err := v.Int64(); err == nil {
			return n
		}
		f, _ := v.Float64()
		return int64(f)
	case float64:
		return int64(v)
	}
	return 0
}

func obj(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}

func arr(v any) []any {
	a, _ := v.([]any)
	return a
}

func (c *Client) setUser(data map[string]any) *User {
	info := obj(data["info"])
	u := &User{
		Username:   str(info, "username"),
		IP:         str(info, "ip"),
		HWID:       str(info, "hwid"),
		CreateDate: num(info, "createdate"),
		LastLogin:  num(info, "lastlogin"),
	}
	for _, s := range arr(info["subscriptions"]) {
		m := obj(s)
		u.Subscriptions = append(u.Subscriptions, Subscription{
			Name: str(m, "subscription"), Level: int(num(m, "level")), Expiry: num(m, "expiry"), TimeLeft: num(m, "timeleft"),
		})
	}
	c.User = u
	return u
}

func toAppInfo(v any) AppInfo {
	m := obj(v)
	return AppInfo{NumUsers: num(m, "numUsers"), NumOnlineUsers: num(m, "numOnlineUsers"), NumKeys: num(m, "numKeys"), Version: str(m, "version")}
}

// --- API -----------------------------------------------------------------------------

// Init starts a session. It must be called before anything else.
func (c *Client) Init() error {
	data, err := c.request("init", "ver", c.Version, "hash", FileHash(), "hwid", c.HWID)
	if err != nil {
		return err
	}
	c.SessionID = str(data, "sessionid")
	c.AppInfo = toAppInfo(data["appinfo"])
	return nil
}

func (c *Client) Login(username, password string) (*User, error) {
	data, err := c.request("login", "username", username, "pass", password, "hwid", c.HWID)
	if err != nil {
		return nil, err
	}
	return c.setUser(data), nil
}

// Register creates an account by redeeming a license key. email may be empty.
func (c *Client) Register(username, password, key, email string) (*User, error) {
	kv := []string{"username", username, "pass", password, "key", key, "hwid", c.HWID}
	if email != "" {
		kv = append(kv, "email", email)
	}
	data, err := c.request("register", kv...)
	if err != nil {
		return nil, err
	}
	return c.setUser(data), nil
}

// License logs in with just a license key.
func (c *Client) License(key string) (*User, error) {
	data, err := c.request("license", "key", key, "hwid", c.HWID)
	if err != nil {
		return nil, err
	}
	return c.setUser(data), nil
}

// Ticket returns a one-time launch ticket for the logged-in user: valid once, for two minutes,
// on this machine. Pass it to a program you start; the program calls Redeem. fileID may be "".
func (c *Client) Ticket(fileID string) (ticket string, expires int64, err error) {
	kv := []string{}
	if fileID != "" {
		kv = append(kv, "fileid", fileID)
	}
	data, err := c.request("ticket", kv...)
	if err != nil {
		return "", 0, err
	}
	return str(data, "ticket"), num(data, "expires"), nil
}

// Redeem logs this session in with a launch ticket from Ticket. Call Init first. It fails if
// the ticket was used, expired, or was issued on another machine, so a program can refuse
// to run unless a signed-in loader started it.
func (c *Client) Redeem(ticket string) (*User, error) {
	data, err := c.request("redeem", "ticket", ticket, "hwid", c.HWID)
	if err != nil {
		return nil, err
	}
	return c.setUser(data), nil
}

func (c *Client) Upgrade(username, key string) error {
	_, err := c.request("upgrade", "username", username, "key", key, "hwid", c.HWID)
	return err
}

// Check reports whether the session is still authenticated.
func (c *Client) Check() bool {
	_, err := c.request("check")
	return err == nil
}

// CheckBlacklist reports whether this machine's IP or HWID is blacklisted.
func (c *Client) CheckBlacklist() bool {
	_, err := c.request("checkblacklist", "hwid", c.HWID)
	return err == nil
}

// Var fetches a global variable.
func (c *Client) Var(name string) (string, error) {
	data, err := c.request("var", "varid", name)
	return str(data, "value"), err
}

func (c *Client) GetVar(name string) (string, error) {
	data, err := c.request("getvar", "var", name)
	return str(data, "response"), err
}

func (c *Client) SetVar(name, value string) error {
	_, err := c.request("setvar", "var", name, "data", value)
	return err
}

// File downloads a file into memory. When the server sends the file's SHA-256 (in the signed
// response), the contents are checked against it, which also covers large files fetched from
// the signed URL.
func (c *Client) File(fileID string) ([]byte, error) {
	data, err := c.request("file", "fileid", fileID)
	if err != nil {
		return nil, err
	}
	var contents []byte
	if b64 := str(data, "contents"); b64 != "" {
		if contents, err = base64.StdEncoding.DecodeString(b64); err != nil {
			return nil, fail("File contents are not valid base64.")
		}
	} else {
		// Large files can take a while: the API call's 15 s timeout doesn't apply here.
		res, err := downloadClient.Get(str(data, "url"))
		if err != nil {
			return nil, fail("Could not download file: %v", err)
		}
		defer res.Body.Close()
		if res.StatusCode != http.StatusOK {
			return nil, fail("Could not download file: HTTP %d", res.StatusCode)
		}
		var body io.Reader = res.Body
		if c.Progress != nil {
			total := res.ContentLength
			if total < 0 {
				total = num(data, "size")
			}
			body = &progressReader{r: res.Body, total: total, report: c.Progress}
		}
		if contents, err = io.ReadAll(body); err != nil {
			return nil, fail("Could not download file: %v", err)
		}
	}
	if want := str(data, "sha256"); want != "" {
		sum := sha256.Sum256(contents)
		if hex.EncodeToString(sum[:]) != want {
			return nil, fail("Downloaded file does not match its signed hash.")
		}
	}
	return contents, nil
}

var downloadClient = &http.Client{Timeout: 30 * time.Minute}

type progressReader struct {
	r      io.Reader
	done   int64
	total  int64
	report func(done, total int64)
	last   time.Time
}

func (p *progressReader) Read(b []byte) (int, error) {
	n, err := p.r.Read(b)
	p.done += int64(n)
	// At most ~20 reports a second, plus the final one.
	if now := time.Now(); err != nil || now.Sub(p.last) >= 50*time.Millisecond {
		p.last = now
		p.report(p.done, p.total)
	}
	return n, err
}

// FileInfo returns a file's name, size, hash, version, release and cache key without downloading it.
func (c *Client) FileInfo(fileID string) (*FileInfo, error) {
	data, err := c.request("file", "fileid", fileID, "meta", "1")
	if err != nil {
		return nil, err
	}
	return &FileInfo{
		Name: str(data, "name"), Size: num(data, "size"), SHA256: str(data, "sha256"),
		Version: str(data, "version"), Release: str(data, "release"), Notes: str(data, "notes"), CacheKey: str(data, "cachekey"),
	}, nil
}

// Webhook calls a seller-configured webhook. params, body and contentType may be empty.
func (c *Client) Webhook(webID, params, body, contentType string) (string, error) {
	if contentType == "" {
		contentType = "application/json"
	}
	kv := []string{"webid", webID, "params", params, "conttype", contentType}
	if body != "" {
		kv = append(kv, "body", body)
	}
	data, err := c.request("webhook", kv...)
	return str(data, "response"), err
}

func (c *Client) Log(message string) error {
	pcUser := ""
	if u, err := user.Current(); err == nil {
		pcUser = u.Username
	}
	_, err := c.request("log", "message", message, "pcuser", pcUser)
	return err
}

func (c *Client) Ban(reason string) error {
	_, err := c.request("ban", "reason", reason)
	return err
}

// Tamper reports tampering the client detected: kind is "debugger", "tool", "hook" or
// "modified", detail names what was found (e.g. "x64dbg.exe"). Warden counts strikes per PC
// and account and answers with what to do: "continue", "refuse" (stop, and show message) or
// "banned". The seller chooses the policy on the dashboard. Needs Init (sign-in optional);
// c.HWID is sent so strikes count against the PC.
func (c *Client) Tamper(kind, detail string) (action, message string, err error) {
	data, err := c.request("tamper", "kind", kind, "detail", detail, "hwid", c.HWID)
	if err != nil {
		return "", "", err
	}
	action, _ = data["action"].(string)
	message, _ = data["message"].(string)
	if action == "" {
		action = "continue"
	}
	return action, message, nil
}

func (c *Client) FetchOnline() ([]string, error) {
	data, err := c.request("fetchonline")
	if err != nil {
		return nil, err
	}
	var names []string
	for _, u := range arr(data["users"]) {
		names = append(names, str(obj(u), "credential"))
	}
	return names, nil
}

func (c *Client) FetchStats() (AppInfo, error) {
	data, err := c.request("fetchstats")
	if err != nil {
		return AppInfo{}, err
	}
	c.AppInfo = toAppInfo(data["appinfo"])
	return c.AppInfo, nil
}

func (c *Client) ChatGet(channel string) ([]ChatMessage, error) {
	data, err := c.request("chatget", "channel", channel)
	if err != nil {
		return nil, err
	}
	var out []ChatMessage
	for _, m := range arr(data["messages"]) {
		mm := obj(m)
		out = append(out, ChatMessage{Author: str(mm, "author"), Message: str(mm, "message"), Timestamp: num(mm, "timestamp")})
	}
	return out, nil
}

func (c *Client) ChatSend(channel, message string) error {
	_, err := c.request("chatsend", "channel", channel, "message", message)
	return err
}

func (c *Client) Logout() error {
	if _, err := c.request("logout"); err != nil {
		return err
	}
	c.SessionID = ""
	c.User = nil
	return nil
}

// AsError reports whether err is a Warden error and returns it.
func AsError(err error) (*Error, bool) {
	var e *Error
	ok := errors.As(err, &e)
	return e, ok
}

// FileHash is the SHA-256 of the running executable, for the dashboard's hash check.
func FileHash() string {
	path, err := os.Executable()
	if err != nil {
		return ""
	}
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}

// HardwareID returns a hashed, stable identifier for this machine.
// hidden stops a console window flashing up when a windowed (GUI) program runs cmd. It sets
// Windows' HideWindow and CREATE_NO_WINDOW through reflection, since those fields only exist
// in the Windows build of syscall.SysProcAttr; elsewhere it does nothing.
func hidden(cmd *exec.Cmd) *exec.Cmd {
	attr := reflect.New(reflect.TypeOf(cmd.SysProcAttr).Elem())
	hide, flags := attr.Elem().FieldByName("HideWindow"), attr.Elem().FieldByName("CreationFlags")
	if !hide.IsValid() || !flags.IsValid() {
		return cmd
	}
	hide.SetBool(true)
	flags.SetUint(0x08000000) // CREATE_NO_WINDOW
	cmd.SysProcAttr = attr.Interface().(*syscall.SysProcAttr)
	return cmd
}

func HardwareID() string {
	raw := ""
	switch runtime.GOOS {
	case "windows":
		if out, err := hidden(exec.Command("reg", "query", `HKLM\SOFTWARE\Microsoft\Cryptography`, "/v", "MachineGuid")).Output(); err == nil {
			if m := regexp.MustCompile(`MachineGuid\s+REG_SZ\s+(\S+)`).FindSubmatch(out); m != nil {
				raw = string(m[1])
			}
		}
	case "darwin":
		if out, err := exec.Command("ioreg", "-rd1", "-c", "IOPlatformExpertDevice").Output(); err == nil {
			if m := regexp.MustCompile(`"IOPlatformUUID" = "([^"]+)"`).FindSubmatch(out); m != nil {
				raw = string(m[1])
			}
		}
	default:
		for _, f := range []string{"/etc/machine-id", "/var/lib/dbus/machine-id"} {
			if b, err := os.ReadFile(f); err == nil {
				raw = strings.TrimSpace(string(b))
				break
			}
		}
	}
	if raw == "" {
		raw, _ = os.Hostname()
	}
	sum := sha256.Sum256([]byte("warden:" + raw))
	return hex.EncodeToString(sum[:])
}
