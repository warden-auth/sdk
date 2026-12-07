# Warden Unity example

1. Copy the `Assets/Warden` folder into your Unity project's `Assets` folder. It contains the SDK (`WardenClient.cs`) and the `WardenLogin` sample.
2. Add the **WardenLogin** component to a GameObject in your first scene.
3. Fill in its **Application credentials** (in `WardenLogin.cs` or in the Inspector) from your app's Overview → *Credentials* card.
4. Press Play and enter a license key. Gate your game on `WardenLogin.IsAuthenticated`.

Requires Unity 2021.3 or newer (.NET Standard 2.1 API compatibility level, the default). The SDK uses only `System.Net.Http` and the base library, with no packages.

For IL2CPP builds, keep `Warden` from being stripped by adding it to a `link.xml`:

```xml
<linker><assembly fullname="Assembly-CSharp"><namespace fullname="Warden" preserve="all"/></assembly></linker>
```
