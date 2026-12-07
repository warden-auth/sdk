' Warden VB.NET example.
' 1. Fill in the block below from the Warden dashboard
'    (Dashboard -> your app -> Overview -> Credentials card: Application ID, Public key, API URL).
' 2. Run:  dotnet run      (or open WardenExample.vbproj in Visual Studio)

Imports Warden

Module Program
    ' ---- Application credentials (replace with the values from your dashboard) ----
    Const AppId As String = "YOUR_APP_ID"
    Const PublicKey As String = "YOUR_PUBLIC_KEY"
    Const Version As String = "1.0"
    Const ApiUrl As String = "https://wardenauth.dev/api/v1"
    ' -------------------------------------------------------------------------------

    Private Function Fmt(ts As Long?) As String
        If Not ts.HasValue OrElse ts.Value <= 0 Then Return "never"
        Return DateTimeOffset.FromUnixTimeSeconds(ts.Value).LocalDateTime.ToString("yyyy-MM-dd HH:mm")
    End Function

    Private Function Ask(prompt As String) As String
        Console.Write(prompt)
        Return If(Console.ReadLine(), "").Trim()
    End Function

    Sub Main()
        Try
            Run().GetAwaiter().GetResult()
        Catch ex As WardenException
            Console.WriteLine(vbCrLf & "Error: " & ex.Message)
        End Try
        Console.WriteLine(vbCrLf & "Press Enter to exit...")
        Console.ReadLine()
    End Sub

    Private Async Function Run() As Task
        Using app As New WardenClient(AppId, PublicKey, Version, ApiUrl)
            Console.WriteLine("Connecting...")
            Await app.InitAsync()
            Console.WriteLine($"Connected. Users: {app.AppInfo.NumUsers}  Online: {app.AppInfo.NumOnlineUsers}" & vbCrLf)

            Console.WriteLine("[1] Login" & vbCrLf & "[2] Register" & vbCrLf & "[3] Upgrade (add a key to an account)" & vbCrLf & "[4] License key only")
            Select Case Ask(vbCrLf & "Choose an option: ")
                Case "1"
                    Dim username = Ask("Username: ")
                    Await app.LoginAsync(username, Ask("Password: "))
                Case "2"
                    Dim username = Ask("Username: ")
                    Dim password = Ask("Password: ")
                    Await app.RegisterAsync(username, password, Ask("License key: "))
                Case "3"
                    Dim username = Ask("Username: ")
                    Await app.UpgradeAsync(username, Ask("License key: "))
                    Console.WriteLine("Upgraded. Log in to use the new subscription.")
                    Return
                Case "4"
                    Await app.LicenseAsync(Ask("License key: "))
                Case Else
                    Console.WriteLine("Unknown option.")
                    Return
            End Select

            Dim user = app.User
            Console.WriteLine(vbCrLf & "Logged in as " & user.Username)
            Console.WriteLine("  IP address:   " & user.Ip)
            Console.WriteLine("  Created:      " & Fmt(user.CreateDate))
            Console.WriteLine("  Last login:   " & Fmt(user.LastLogin))
            Console.WriteLine("  Subscriptions:")
            For Each s In user.Subscriptions
                Console.WriteLine($"    - {s.Name} (level {s.Level}), expires {Fmt(s.Expiry)}")
            Next

            ' Your application code goes here. For example, read a server-side variable:
            '   Dim motd = Await app.VarAsync("motd")

            Console.WriteLine(vbCrLf & "Session valid: " & (Await app.CheckAsync()).ToString())
        End Using
    End Function
End Module
