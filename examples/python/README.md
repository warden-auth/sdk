# Warden Python example

1. Open `main.py` and fill in the **Application credentials** block from your app's Overview → *Credentials* card, which has copy buttons for the Application ID, Public key and API URL.
2. Run it:

```bash
python main.py
```

No `pip install` needed. `warden_auth.py` uses only the Python standard library. (If the `cryptography` package is installed it's used for faster signature checks, but it isn't required.)

To ship it as a single executable: `pyinstaller --onefile main.py`.

Starting your own project instead? Install the SDK as a package. The command is under *Add Warden to your project* on your app's Overview.
