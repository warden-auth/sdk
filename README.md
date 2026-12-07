<!--
  Template for github.com/warden-auth/sdk's README. npm run sdk:publish fills in the {{…}}
  sections from lib/sdk-languages.ts and lib/sdk-versions.ts, so install commands, quick starts,
  method names and versions always match what the dashboard shows. Edit the prose here.
-->
<div align="center">

<a href="https://wardenauth.dev"><img src=".github/logo.svg" width="88" alt="Warden logo"></a>

# Warden SDKs

**License keys, HWID locking, subscriptions and signed responses for your software.**<br>
Official client libraries for [Warden](https://wardenauth.dev), in 17 languages.

[![License: MIT](https://img.shields.io/badge/license-MIT-35c177?style=flat-square)](LICENSE)
[![Languages](https://img.shields.io/badge/languages-17-35c177?style=flat-square)](#install-and-quick-start)
[![Signed responses](https://img.shields.io/badge/responses-Ed25519%20signed-35c177?style=flat-square)](#security-model)
[![Docs](https://img.shields.io/badge/docs-wardenauth.dev-0a0a0a?style=flat-square)](https://wardenauth.dev/docs)

[**Website**](https://wardenauth.dev) &nbsp;·&nbsp;
[**Docs**](https://wardenauth.dev/docs) &nbsp;·&nbsp;
[**Moving from KeyAuth**](https://wardenauth.dev/docs/guides/moving-from-keyauth) &nbsp;·&nbsp;
[**Create a free account**](https://wardenauth.dev/register)

</div>

<br>

## Contents

- [What Warden does](#what-warden-does)
- [How it works](#how-it-works)
- [Before you start](#before-you-start)
- [Install and quick start](#install-and-quick-start)
- [Signing users in](#signing-users-in)
- [Methods](#methods)
- [Users and subscriptions](#users-and-subscriptions)
- [Errors](#errors)
- [Machine IDs (HWID)](#machine-ids-hwid)
- [Updates and integrity checks](#updates-and-integrity-checks)
- [Files, variables and webhooks](#files-variables-and-webhooks)
- [Security model](#security-model)
- [Examples](#examples)
- [Seller API and Discord bot](#seller-api-and-discord-bot)
- [Versions](#versions)
- [Running the tests](#running-the-tests)
- [Support](#support)
- [License](#license)

## What Warden does

Warden is a hosted licensing and authentication service for people who sell software. You manage everything from the [dashboard](https://wardenauth.dev/dashboard); your program uses one of these SDKs to check who's allowed in.

| Feature | What you get |
| --- | --- |
| 🔑 **License keys** | Generate keys in bulk with your own format, levels and durations. Ban, extend or reset them in a click. |
| 🖥️ **HWID locking** | Each key or account works on one machine. Customers can reset their own PC from the customer portal, within limits you set. |
| 📦 **Subscriptions** | Keys grant subscriptions by level, with expiry times your program can read. |
| ✍️ **Signed responses** | Every reply from the server is signed for your app alone, so a fake server or edited reply is rejected. |
| 📁 **Files, variables, webhooks** | Deliver your build after sign-in, keep settings server-side and call APIs without exposing their keys. |
| 🧰 **Everything around it** | A ready-made Windows loader, reseller ordering, key-sharing detection, a customer portal, chat, logs and analytics. |

Your first app is free. See [pricing](https://wardenauth.dev/#pricing).

## How it works

```mermaid
sequenceDiagram
    autonumber
    participant P as Your program (SDK)
    participant W as Warden server
    P->>W: init (app ID, version, file hash, HWID, fresh nonce)
    W-->>P: session + signature
    Note over P: SDK verifies signature, timestamp and nonce
    P->>W: license / login / register (key or credentials)
    W-->>P: user + subscriptions + signature
    Note over P: Rejected if anything was tampered with
    P->>W: var / file / webhook / log … (same session)
```

1. **`init`** opens a session. The server checks your app's version, the program's hash and whether the machine is blacklisted.
2. **`license`**, **`login`** or **`register`** signs the user in and returns who they are and what they've paid for.
3. Everything after that (variables, files, webhooks, chat) uses the same session.

Every response is checked by the SDK before your code sees it. If a check fails, the call fails.

## Before you start

1. [Create a Warden account](https://wardenauth.dev/register) and an application.
2. On the app's **Subscriptions** page, add at least one subscription (for example *Premium*, level 1).
3. On **Licenses**, generate a key to test with.
4. Open the app's **Overview**. The **Credentials** card has the three values every SDK needs:

| Value | What it is | Safe in your program? |
| --- | --- | --- |
| **Application ID** | Identifies your app. | ✅ Yes |
| **Public key** | Verifies the server's signatures. It can't sign anything. | ✅ Yes |
| **API URL** | `https://wardenauth.dev/api/v1` | ✅ Yes |
| **Seller key** | Full control of your app through the seller API. | ❌ **Never.** Keep it on your own server or bot. |

> [!TIP]
> The dashboard's **Add Warden to your project** card shows every snippet below with your real credentials already filled in.

## Install and quick start

Pick your language. Each SDK is a single file or package with no third-party dependencies (Rust needs four crates because its standard library has no HTTP or Ed25519).

<details>
<summary><b>Python</b> &nbsp;<code>warden-auth 1.2.0</code></summary>

**Install**

```bash
pip install https://wardenauth.dev/packages/python/warden_auth-1.2.0-py3-none-any.whl
```

Python 3.9+. No other dependencies. Add the same URL to requirements.txt to pin it.

**Quick start** · `main.py`

```python
from warden_auth import Warden, WardenError

app = Warden(
    app_id="YOUR_APP_ID",
    public_key="YOUR_PUBLIC_KEY",
    version="1.0",
    api_url="https://wardenauth.dev/api/v1",
)

app.init()
user = app.license(input("License key: "))
print(f"Welcome {user.username}!")
```

📖 [Full Python guide](https://wardenauth.dev/docs/sdks/python) &nbsp;·&nbsp; 🧪 [Example project](examples/python) &nbsp;·&nbsp; 📄 [Source](sdk/python)

</details>

<details>
<summary><b>C#</b> &nbsp;<code>Warden.Client 1.2.0</code></summary>

**Install**

```bash
dotnet nuget add source https://wardenauth.dev/packages/nuget/index.json -n warden
dotnet add package Warden.Client
```

Run in your project folder (.NET 8+, or .NET Framework 4.7.2+). Adding the source is a one-time step per machine.

**Quick start** · `Program.cs`

```csharp
using Warden;

using var app = new WardenClient(
    appId: "YOUR_APP_ID",
    publicKey: "YOUR_PUBLIC_KEY",
    version: "1.0",
    apiUrl: "https://wardenauth.dev/api/v1");

await app.InitAsync();
Console.Write("License key: ");
var user = await app.LicenseAsync(Console.ReadLine()!);
Console.WriteLine($"Welcome {user.Username}!");
```

📖 [Full C# guide](https://wardenauth.dev/docs/sdks/csharp) &nbsp;·&nbsp; 🧪 [Example project](examples/csharp) &nbsp;·&nbsp; 📄 [Source](sdk/csharp)

</details>

<details>
<summary><b>WPF</b> &nbsp;<code>Warden.Client 1.2.0</code></summary>

**Install**

```bash
dotnet nuget add source https://wardenauth.dev/packages/nuget/index.json -n warden
dotnet add package Warden.Client
```

Same package as C#. Works with WPF and WinForms on .NET 8+ or .NET Framework 4.7.2+.

**Quick start** · `MainWindow.xaml.cs`

```csharp
using System.Windows;
using Warden;

public partial class MainWindow : Window
{
    private readonly WardenClient _app = new WardenClient(
        appId: "YOUR_APP_ID",
        publicKey: "YOUR_PUBLIC_KEY",
        version: "1.0",
        apiUrl: "https://wardenauth.dev/api/v1");

    public MainWindow() => InitializeComponent();

    private async void SignIn_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            await _app.InitAsync();
            var user = await _app.LicenseAsync(KeyBox.Text);
            MessageBox.Show($"Welcome {user.Username}!");
        }
        catch (WardenException ex) { MessageBox.Show(ex.Message); }
    }
}
```

📖 [Full WPF guide](https://wardenauth.dev/docs/sdks/wpf) &nbsp;·&nbsp; 🧪 [Example project](examples/wpf) &nbsp;·&nbsp; 📄 [Source](sdk/csharp)

</details>

<details>
<summary><b>VB.NET</b> &nbsp;<code>Warden.Client 1.2.0</code></summary>

**Install**

```bash
curl -o Warden/WardenClient.cs --create-dirs https://wardenauth.dev/packages/csharp/1.2.0/WardenClient.cs
curl -o Warden/Warden.csproj https://wardenauth.dev/packages/csharp/1.2.0/Warden.csproj
dotnet add reference Warden/Warden.csproj
```

Run in your project folder (.NET 8+). VB.NET can't compile C# source, so the SDK is a tiny C# library your project references.

**Quick start** · `Program.vb`

```vb
Imports Warden

Module Program
    Sub Main()
        Dim app As New WardenClient("YOUR_APP_ID",
            "YOUR_PUBLIC_KEY",
            "1.0", "https://wardenauth.dev/api/v1")

        app.InitAsync().GetAwaiter().GetResult()
        Console.Write("License key: ")
        Dim user = app.LicenseAsync(Console.ReadLine()).GetAwaiter().GetResult()
        Console.WriteLine("Welcome " & user.Username & "!")
    End Sub
End Module
```

📖 [Full VB.NET guide](https://wardenauth.dev/docs/sdks/vbnet) &nbsp;·&nbsp; 🧪 [Example project](examples/vbnet) &nbsp;·&nbsp; 📄 [Source](sdk/csharp)

</details>

<details>
<summary><b>Unity</b> &nbsp;<code>Warden.Client 1.2.0</code></summary>

**Install**

```bash
curl -o Assets/Warden/WardenClient.cs --create-dirs https://wardenauth.dev/packages/csharp/1.2.0/WardenClient.cs
```

Run in your Unity project folder (Unity 2021.3+). The HWID comes from SystemInfo.deviceUniqueIdentifier.

**Quick start** · `WardenLogin.cs`

```csharp
using UnityEngine;
using Warden;

public class WardenLogin : MonoBehaviour
{
    private WardenClient _app;

    private async void Start()
    {
        _app = new WardenClient("YOUR_APP_ID",
            "YOUR_PUBLIC_KEY",
            "1.0", "https://wardenauth.dev/api/v1");
        await _app.InitAsync();
    }

    public async void SignIn(string key)
    {
        try
        {
            var user = await _app.LicenseAsync(key);
            Debug.Log($"Welcome {user.Username}!");
        }
        catch (WardenException ex) { Debug.LogError(ex.Message); }
    }

    private void OnDestroy() => _app?.Dispose();
}
```

📖 [Full Unity guide](https://wardenauth.dev/docs/sdks/unity) &nbsp;·&nbsp; 🧪 [Example project](examples/unity) &nbsp;·&nbsp; 📄 [Source](sdk/csharp)

</details>

<details>
<summary><b>Java</b> &nbsp;<code>v1.2.0</code></summary>

**Install**

```bash
curl -o src/main/java/warden/Warden.java --create-dirs https://wardenauth.dev/packages/java/1.2.0/Warden.java
```

Java 17+. A single file with no dependencies: put it in your source tree as package warden.

**Quick start** · `Main.java`

```java
import warden.Warden;

public class Main {
    public static void main(String[] args) throws Exception {
        Warden app = new Warden(
            "YOUR_APP_ID",
            "YOUR_PUBLIC_KEY",
            "1.0",
            "https://wardenauth.dev/api/v1");

        app.init();
        String key = System.console().readLine("License key: ");
        Warden.User user = app.license(key);
        System.out.println("Welcome " + user.username() + "!");
    }
}
```

📖 [Full Java guide](https://wardenauth.dev/docs/sdks/java) &nbsp;·&nbsp; 🧪 [Example project](examples/java) &nbsp;·&nbsp; 📄 [Source](sdk/java)

</details>

<details>
<summary><b>Go</b> &nbsp;<code>v1.4.1</code></summary>

**Install**

```bash
curl -o warden/warden.go --create-dirs https://wardenauth.dev/packages/go/1.4.1/warden.go
```

Go 1.21+, standard library only. Run it in your module folder, then import it as <module>/warden (the module name is in go.mod).

**Quick start** · `main.go`

```go
package main

import (
    "fmt"

    "myapp/warden" // <your module>/warden
)

func main() {
    app, err := warden.New(
        "YOUR_APP_ID",
        "YOUR_PUBLIC_KEY",
        "1.0",
        "https://wardenauth.dev/api/v1")
    if err != nil {
        panic(err)
    }
    if err := app.Init(); err != nil {
        panic(err)
    }

    var key string
    fmt.Print("License key: ")
    fmt.Scanln(&key)
    user, err := app.License(key)
    if err != nil {
        fmt.Println(err)
        return
    }
    fmt.Printf("Welcome %s!\n", user.Username)
}
```

📖 [Full Go guide](https://wardenauth.dev/docs/sdks/go) &nbsp;·&nbsp; 🧪 [Example project](examples/go) &nbsp;·&nbsp; 📄 [Source](sdk/go)

</details>

<details>
<summary><b>Rust</b> &nbsp;<code>v1.3.0</code></summary>

**Install**

```bash
curl -o src/warden.rs https://wardenauth.dev/packages/rust/1.3.0/warden.rs
cargo add ureq@3 serde_json ed25519-dalek@2 sha2@0.10
```

Rust 1.71+. The SDK is one module file; the cargo add line pulls in its four dependencies.

**Quick start** · `src/main.rs`

```rust
mod warden;

fn main() -> Result<(), warden::WardenError> {
    let mut app = warden::Warden::new(
        "YOUR_APP_ID",
        "YOUR_PUBLIC_KEY",
        "1.0",
        "https://wardenauth.dev/api/v1",
    )?;
    app.init()?;

    let mut key = String::new();
    println!("License key: ");
    std::io::stdin().read_line(&mut key).ok();
    let user = app.license(key.trim())?;
    println!("Welcome {}!", user.username);
    Ok(())
}
```

📖 [Full Rust guide](https://wardenauth.dev/docs/sdks/rust) &nbsp;·&nbsp; 🧪 [Example project](examples/rust) &nbsp;·&nbsp; 📄 [Source](sdk/rust)

</details>

<details>
<summary><b>PHP</b> &nbsp;<code>v1.2.0</code></summary>

**Install**

```bash
curl -o Warden.php https://wardenauth.dev/packages/php/1.2.0/Warden.php
```

PHP 8.1+, no extensions required. HTTPS API URLs need ext-openssl or ext-curl enabled.

**Quick start** · `main.php`

```php
<?php
require_once __DIR__ . '/Warden.php';

$app = new Warden\Client(
    'YOUR_APP_ID',
    'YOUR_PUBLIC_KEY',
    '1.0',
    'https://wardenauth.dev/api/v1',
);

try {
    $app->init();
    $user = $app->license(readline('License key: '));
    echo "Welcome {$user->username}!\n";
} catch (Warden\WardenException $e) {
    echo $e->getMessage(), "\n";
}
```

📖 [Full PHP guide](https://wardenauth.dev/docs/sdks/php) &nbsp;·&nbsp; 🧪 [Example project](examples/php) &nbsp;·&nbsp; 📄 [Source](sdk/php)

</details>

<details>
<summary><b>Ruby</b> &nbsp;<code>v1.2.0</code></summary>

**Install**

```bash
curl -o warden_auth.rb https://wardenauth.dev/packages/ruby/1.2.0/warden_auth.rb
```

Ruby 3.0+, standard library only. The module is WardenAuth, so it won't clash with the warden Rack gem.

**Quick start** · `main.rb`

```ruby
require_relative "warden_auth"

app = WardenAuth::Client.new(
  app_id: "YOUR_APP_ID",
  public_key: "YOUR_PUBLIC_KEY",
  version: "1.0",
  api_url: "https://wardenauth.dev/api/v1",
)

app.init
print "License key: "
user = app.license($stdin.gets.strip)
puts "Welcome #{user.username}!"
```

📖 [Full Ruby guide](https://wardenauth.dev/docs/sdks/ruby) &nbsp;·&nbsp; 🧪 [Example project](examples/ruby) &nbsp;·&nbsp; 📄 [Source](sdk/ruby)

</details>

<details>
<summary><b>Perl</b> &nbsp;<code>v1.2.0</code></summary>

**Install**

```bash
curl -o WardenAuth.pm https://wardenauth.dev/packages/perl/1.2.0/WardenAuth.pm
cpanm CryptX IO::Socket::SSL
```

Perl 5.20+, core modules only. CryptX is optional but makes signature checks instant; IO::Socket::SSL is needed for https.

**Quick start** · `main.pl`

```perl
use strict;
use warnings;
use lib '.';
use WardenAuth;

my $app = WardenAuth->new(
    app_id     => 'YOUR_APP_ID',
    public_key => 'YOUR_PUBLIC_KEY',
    version    => '1.0',
    api_url    => 'https://wardenauth.dev/api/v1',
);

$app->init;
print 'License key: ';
chomp(my $key = <STDIN>);
my $user = $app->license($key);
print "Welcome $user->{username}!\n";
```

📖 [Full Perl guide](https://wardenauth.dev/docs/sdks/perl) &nbsp;·&nbsp; 🧪 [Example project](examples/perl) &nbsp;·&nbsp; 📄 [Source](sdk/perl)

</details>

<details>
<summary><b>Lua</b> &nbsp;<code>v1.2.0</code></summary>

**Install**

```bash
curl -o warden.lua https://wardenauth.dev/packages/lua/1.2.0/warden.lua
```

Lua 5.3 or 5.4, no rocks needed. Uses LuaSocket if installed, otherwise the curl command; hosts with their own HTTP can pass an http function.

**Quick start** · `main.lua`

```lua
local warden = require("warden")

local app = warden.new{
  app_id = "YOUR_APP_ID",
  public_key = "YOUR_PUBLIC_KEY",
  version = "1.0",
  api_url = "https://wardenauth.dev/api/v1",
}

app:init()
io.write("License key: ")
local user = app:license(io.read("l"))
print("Welcome " .. user.username .. "!")
```

📖 [Full Lua guide](https://wardenauth.dev/docs/sdks/lua) &nbsp;·&nbsp; 🧪 [Example project](examples/lua) &nbsp;·&nbsp; 📄 [Source](sdk/lua)

</details>

<details>
<summary><b>JavaScript</b> &nbsp;<code>warden-auth 1.2.0</code></summary>

**Install**

```bash
npm install https://wardenauth.dev/packages/npm/warden-auth-1.2.0.tgz
```

Node 20+ or any modern browser. No other dependencies.

**Quick start** · `main.js`

```javascript
import { Warden } from "warden-auth"

const app = new Warden({
  appId: "YOUR_APP_ID",
  publicKey: "YOUR_PUBLIC_KEY",
  version: "1.0",
  apiUrl: "https://wardenauth.dev/api/v1",
})

await app.init()
const user = await app.license(key)
console.log(`Welcome ${user.username}!`)
```

📖 [Full JavaScript guide](https://wardenauth.dev/docs/sdks/javascript) &nbsp;·&nbsp; 🧪 [Example project](examples/javascript) &nbsp;·&nbsp; 📄 [Source](sdk/js)

</details>

<details>
<summary><b>TypeScript</b> &nbsp;<code>warden-auth 1.2.0</code></summary>

**Install**

```bash
npm install https://wardenauth.dev/packages/npm/warden-auth-1.2.0.tgz
```

Same package as JavaScript. Types are included, no @types package needed.

**Quick start** · `main.ts`

```typescript
import { Warden, WardenError, type User } from "warden-auth"

const app = new Warden({
  appId: "YOUR_APP_ID",
  publicKey: "YOUR_PUBLIC_KEY",
  version: "1.0",
  apiUrl: "https://wardenauth.dev/api/v1",
})

await app.init()
const user: User = await app.license(key)
console.log(`Welcome ${user.username}!`)
```

📖 [Full TypeScript guide](https://wardenauth.dev/docs/sdks/typescript) &nbsp;·&nbsp; 🧪 [Example project](examples/typescript) &nbsp;·&nbsp; 📄 [Source](sdk/js)

</details>

<details>
<summary><b>React</b> &nbsp;<code>warden-auth 1.2.0</code></summary>

**Install**

```bash
npm install https://wardenauth.dev/packages/npm/warden-auth-1.2.0.tgz
```

In the browser the HWID is a random ID kept in localStorage, so locking is per browser profile.

**Quick start** · `App.jsx`

```jsx
import { useRef, useState } from "react"
import { Warden } from "warden-auth"

const app = new Warden({
  appId: "YOUR_APP_ID",
  publicKey: "YOUR_PUBLIC_KEY",
  version: "1.0",
  apiUrl: "https://wardenauth.dev/api/v1",
})

export default function App() {
  const ready = useRef(app.init())
  const [user, setUser] = useState(null)

  async function signIn(key) {
    await ready.current
    setUser(await app.license(key))
  }
  // …render a license key form that calls signIn(key)
}
```

📖 [Full React guide](https://wardenauth.dev/docs/sdks/react) &nbsp;·&nbsp; 🧪 [Example project](examples/react) &nbsp;·&nbsp; 📄 [Source](sdk/js)

</details>

<details>
<summary><b>Vue</b> &nbsp;<code>warden-auth 1.2.0</code></summary>

**Install**

```bash
npm install https://wardenauth.dev/packages/npm/warden-auth-1.2.0.tgz
```

In the browser the HWID is a random ID kept in localStorage, so locking is per browser profile.

**Quick start** · `App.vue`

```vue
<script setup>
import { ref } from "vue"
import { Warden } from "warden-auth"

const app = new Warden({
  appId: "YOUR_APP_ID",
  publicKey: "YOUR_PUBLIC_KEY",
  version: "1.0",
  apiUrl: "https://wardenauth.dev/api/v1",
})
const ready = app.init()
const user = ref(null)

async function signIn(key) {
  await ready
  user.value = await app.license(key)
}
</script>
```

📖 [Full Vue guide](https://wardenauth.dev/docs/sdks/vue) &nbsp;·&nbsp; 🧪 [Example project](examples/vue) &nbsp;·&nbsp; 📄 [Source](sdk/js)

</details>

<details>
<summary><b>C++</b> &nbsp;<code>v1.2.0</code></summary>

**Install**

```bash
curl -o warden.hpp https://wardenauth.dev/packages/cpp/1.2.0/warden.hpp
```

One header, C++17. No dependencies on Windows (Visual Studio links the system libraries itself; MinGW: -lwinhttp -lbcrypt). Linux/macOS: -lcurl.

**Quick start** · `main.cpp`

```cpp
#include <iostream>
#include "warden.hpp"

int main() {
    warden::Client app(
        "YOUR_APP_ID",
        "YOUR_PUBLIC_KEY",
        "1.0",
        "https://wardenauth.dev/api/v1");

    if (!app.init().success) return 1;

    std::string key;
    std::cout << "License key: ";
    std::getline(std::cin, key);
    auto res = app.license(key);
    if (!res.success) return 1;
    std::cout << "Welcome " << app.user.username << "\n";
}
```

📖 [Full C++ guide](https://wardenauth.dev/docs/sdks/cpp) &nbsp;·&nbsp; 🧪 [Example project](examples/cpp) &nbsp;·&nbsp; 📄 [Source](sdk/cpp)

</details>

## Signing users in

There are three ways in. Use whichever matches how you sell:

| Call | The customer enters | Use it when |
| --- | --- | --- |
| `license(key)` | Just a key | You sell keys and don't want accounts. The key is the account. |
| `register(username, password, key)` | A new username and password, plus a key | You want accounts. Registering redeems the key onto the account. |
| `login(username, password)` | Their username and password | Returning customers with an account. |
| `upgrade(username, key)` | An extra key | Adding time or a higher tier to an existing account. |

All of them check bans, the HWID lock and that the user has an active subscription. On success the SDK keeps the signed-in user (see [Users and subscriptions](#users-and-subscriptions)).

## Methods

Every SDK has the same methods. Names follow each language's style:

| Method | What it does |
| --- | --- |
| `init` | Start a session. Call this first. |
| `login` | Log in with a username and password. |
| `register` | Create an account by redeeming a license key. |
| `license` | Log in with just a license key. |
| `upgrade` | Redeem another key on an existing account. |
| `check` | Whether the session is still logged in. |
| `check_blacklist` | Whether this machine's IP or HWID is blacklisted. |
| `var` | Read a global variable. |
| `get_var` | Read one of the user's variables. |
| `set_var` | Write one of the user's variables. |
| `file` | Download a file into memory. |
| `webhook` | Call one of your webhooks through the server. |
| `log` | Send a log line to your dashboard. |
| `ban` | Ban the current user (e.g. after detecting a debugger). |
| `tamper` | Report a debugger, cracking tool, hook or modified client; follow the action Warden returns. |
| `fetch_online` | Usernames with a logged-in session. |
| `fetch_stats` | User, online and key counts. |
| `chat_get` | The last 50 messages in a channel. |
| `chat_send` | Post to a channel. |
| `logout` | End the session. |

**Names in each language**

| Languages | For example |
| --- | --- |
| Python, Rust, Ruby, Perl, Lua | `license`, `get_var`, `check_blacklist` |
| C#, WPF, VB.NET, Unity | `LicenseAsync`, `GetVarAsync`, `CheckBlacklistAsync` |
| Java, PHP, JavaScript, TypeScript, React, Vue | `license`, `getVar`, `checkBlacklist` |
| Go | `License`, `GetVar`, `CheckBlacklist` |
| C++ | `license`, `get_var`, `check_blacklist` (and `register_user`, since `register` is reserved) |

Methods that act on the signed-in user (`get_var`, `set_var`, `ban`, `chat_get`, `chat_send`) need `license`, `login` or `register` first. `check` and `check_blacklist` return a boolean and never throw.

## Users and subscriptions

After signing in, the SDK holds the user:

| Field | Meaning |
| --- | --- |
| `username` | The account name (for key-only sign-in, the key). |
| `ip` | The IP the server saw. |
| `hwid` | The machine the account is locked to. |
| `createdate` | When the account was created (Unix seconds). |
| `lastlogin` | The previous sign-in (Unix seconds), or empty on the first. |
| `subscriptions` | A list of `{ name, level, expiry, timeleft }`: what they have and for how long (seconds). |

Field names follow each language's style, for example `user.Username` in C# and `user.username` in Python and JavaScript.

```python
for sub in user.subscriptions:
    days = sub.timeleft // 86400
    print(f"{sub.name}: {days} days left")
```

## Errors

When the server says no (wrong key, expired, banned, HWID mismatch, wrong version) or a response fails verification, the call fails with the server's message, ready to show to the user.

| Language | How failures arrive |
| --- | --- |
| Python | raises `WardenError` |
| C#, WPF, VB.NET, Unity | throws `WardenException` |
| JavaScript, TypeScript, React, Vue | rejects with `WardenError` |
| Java | throws `WardenException` |
| Go | returns an `error` (`*warden.Error`) |
| Rust | returns `Err(WardenError)` |
| PHP | throws `Warden\WardenException` |
| Ruby | raises `WardenAuth::Error` |
| Perl | `die`s with the message (catch with `eval`) |
| Lua | raises an error (catch with `pcall`) |
| C++ | every call returns a result with `.success` and `.message` |

Common messages: `License key not found.`, `No active subscription. Your license may have expired.`, `HWID mismatch. This license is locked to another machine…`, `Application is paused by the developer.`, and `Invalid application version. Please update.` (with your `download` link in the response).

## Machine IDs (HWID)

The SDKs read the same ID on the same machine, so a key locked in one language works in another:

| Platform | Source |
| --- | --- |
| Windows | `MachineGuid` from the registry |
| macOS | `IOPlatformUUID` |
| Linux | `/etc/machine-id` |
| Browsers | A random ID kept in `localStorage` (per browser profile) |
| Unity | `SystemInfo.deviceUniqueIdentifier` |

The raw value is hashed (`SHA-256("warden:" + id)`) before it leaves the machine. You can set your own HWID before `init` if you need to.

## Updates and integrity checks

- **Version check.** `init` sends the version you passed in. If it doesn't match the version set in your dashboard, `init` fails and the response includes your download link, so you can send users to the update.
- **Integrity check.** `init` also sends a SHA-256 hash of the running program. Put your release build's hash under **Settings → Expected file hash** and turn on **Enforce file hash**, and modified copies are refused.
- **Pausing.** Pausing the app in the dashboard stops new sign-ins everywhere, instantly.

## Files, variables and webhooks

```python
# A global variable (set in the dashboard): no secrets in your build.
motd = app.var("motd")

# Per-user storage.
app.set_var("theme", "dark")
theme = app.get_var("theme")

# A file you uploaded, delivered after sign-in as bytes in memory.
data = app.file("FILE_ID")

# Call another API through Warden, so its key never ships in your program.
reply = app.webhook("WEBHOOK_ID", params="?user=" + user.username)

# Report something to your dashboard's logs, or ban the user outright.
app.log("Opened the premium menu")
app.ban("Debugger detected")
```

See [Files & releases](https://wardenauth.dev/docs/guides/files-and-releases) for versioned builds and the [Warden loader](https://wardenauth.dev/docs/guides/loader) if you'd rather not write a loader at all.

## Security model

Every SDK performs these checks, in this order, on every response:

1. **Signature.** The body and timestamp must carry a valid Ed25519 signature from your app's private key, which never leaves the server.
2. **Timestamp.** The response must be signed within 300 seconds of the local clock.
3. **Nonce.** The response must echo the random nonce this request sent, so old responses can't be replayed.

Only then is the data used, and a rejected response never changes the SDK's state. The full contract is in [`PROTOCOL.md`](PROTOCOL.md), and every SDK is held to it by the [conformance suite](tests/sdk).

> [!IMPORTANT]
> No check that runs on the customer's machine can stop someone who edits your program to skip it. Keep what matters on the server: deliver your build with `file` after sign-in, keep settings in variables, and use webhooks for anything secret. The guide [Protecting your app](https://wardenauth.dev/docs/guides/protecting-your-app) explains what Warden protects against and what it can't.

## Examples

Complete programs, with the SDK file already next to them. Fill in the credentials block and run.

| Example | Run it |
| --- | --- |
| [Python](examples/python) | `python main.py` |
| [C# console](examples/csharp) | `dotnet run` |
| [WPF window](examples/wpf) | `dotnet run` |
| [VB.NET](examples/vbnet) | `dotnet run` |
| [Unity](examples/unity) | Copy `Assets/Warden` into your project, add **WardenLogin** to a GameObject |
| [C++](examples/cpp) | `cmake -B build && cmake --build build --config Release` |
| [Java](examples/java) | `java Main.java` (Java 22+) |
| [Go](examples/go) | `go run .` |
| [Rust](examples/rust) | `cargo run` |
| [JavaScript](examples/javascript) | `npm install && node main.js` |
| [TypeScript](examples/typescript) | `npm install && npm start` |
| [React](examples/react) | `npm install && npm run dev` |
| [Vue](examples/vue) | `npm install && npm run dev` |
| [PHP](examples/php) | `php main.php` |
| [Ruby](examples/ruby) | `ruby main.rb` |
| [Perl](examples/perl) | `perl main.pl` |
| [Lua](examples/lua) | `lua main.lua` |

Each example's own README has the details.

## Seller API and Discord bot

The SDKs are for programs your customers run. To automate your side (generate keys from a storefront, ban from a bot) use the [seller API](https://wardenauth.dev/docs#seller-api) with your seller key, from your own server only.

[`examples/discord-bot`](examples/discord-bot) is a ready-made bot built on it: `/genkey`, `/keyinfo`, `/ban`, `/resetkey` and more, with every reply private to whoever ran it.

Coming from KeyAuth? The common seller API calls use the same names, and the [migration guide](https://wardenauth.dev/docs/guides/moving-from-keyauth) covers moving your app, keys and customers.

## Versions

| SDK | Version | Languages | Get it |
| --- | --- | --- | --- |
| Python · `warden-auth` | `1.2.0` | Python | [Download](https://wardenauth.dev/packages/python/warden_auth-1.2.0-py3-none-any.whl) |
| C# · `Warden.Client` | `1.2.0` | C#, WPF, VB.NET, Unity | [NuGet feed](https://wardenauth.dev/packages/nuget/index.json) |
| JavaScript · `warden-auth` | `1.2.0` | JavaScript, TypeScript, React, Vue | [Download](https://wardenauth.dev/packages/npm/warden-auth-1.2.0.tgz) |
| Java | `1.2.0` | Java | [Download](https://wardenauth.dev/packages/java/1.2.0/Warden.java) |
| Go | `1.4.1` | Go | [Download](https://wardenauth.dev/packages/go/1.4.1/warden.go) |
| Rust | `1.3.0` | Rust | [Download](https://wardenauth.dev/packages/rust/1.3.0/warden.rs) |
| PHP | `1.2.0` | PHP | [Download](https://wardenauth.dev/packages/php/1.2.0/Warden.php) |
| Ruby | `1.2.0` | Ruby | [Download](https://wardenauth.dev/packages/ruby/1.2.0/warden_auth.rb) |
| Perl | `1.2.0` | Perl | [Download](https://wardenauth.dev/packages/perl/1.2.0/WardenAuth.pm) |
| Lua | `1.2.0` | Lua | [Download](https://wardenauth.dev/packages/lua/1.2.0/warden.lua) |
| C++ | `1.2.0` | C++ | [Download](https://wardenauth.dev/packages/cpp/1.2.0/warden.hpp) |

Released versions never change, and old ones stay downloadable. See the [changelog](https://wardenauth.dev/changelog).

## Running the tests

```bash
python tests/sdk/run_conformance.py           # every SDK whose toolchain you have installed
python tests/sdk/run_conformance.py go rust   # just these
python tests/sdk/run_conformance.py --strict  # fail instead of skipping missing toolchains
```

The **conformance suite** needs no server: a mock sends valid, tampered, replayed, mis-signed and malformed responses, and each SDK must accept or reject every one exactly as [`PROTOCOL.md`](PROTOCOL.md) says. **`run_smoke.py`** runs a full end-to-end scenario against a real Warden server.

## Support

| For | Go to |
| --- | --- |
| 🐛 **Bugs and requests** | [Open an issue](../../issues) |
| 💬 **Account, billing, setup help** | [wardenauth.dev/contact](https://wardenauth.dev/contact) |
| 🔒 **Security problems** | Please report privately: [wardenauth.dev/security](https://wardenauth.dev/security#report) |
| 🤝 **Partnerships** | [wardenauth.dev/partners](https://wardenauth.dev/partners) |

This repository is published from Warden's main codebase. Pull requests are welcome; accepted changes are applied there and appear here with the next release.

## License

The SDKs and examples are [MIT licensed](LICENSE): use them in free or paid software.
