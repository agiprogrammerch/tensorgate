# DroidOverwatch — Android Device Management

**Part of TensorGate** · Developed by **Arush Shakya**

DroidOverwatch is TensorGate's Android device-management tool. It manages
a connected device over ADB: connection state, screen capture and
mirroring, application management, file transfer, messaging, contacts,
logging, and device control.

> **TensorGate component.** DroidOverwatch only runs when launched from
> TensorGate, which sets the `TENSORGATE_LAUNCHED` handshake. Running
> `droidoverwatch.py` directly prints
> `DroidOverwatch only runs under TensorGate.` and exits.

---

## Launching

From the TensorGate main menu, press:

```
a    → DroidOverwatch
```

---

## Prerequisites

* adb — system package
* scrcpy — system package (screen mirroring)
* xdg-open — standard on most desktops

Install with `pip install -r requirements.txt` from the TensorGate project root. That single file covers TensorGate and every sub-project.

## Usage

Launch from TensorGate. DroidOverwatch presents a numbered menu; enter a
number and press Return. `0` returns to TensorGate.

### Connection

| Option                  | Action                                                         |
|-------------------------|----------------------------------------------------------------|
| View connection history | Show previously seen devices from `connection_log.txt`         |
| Check device            | Show the currently connected device                            |
| Connect device          | Connect over USB, or switch to ADB-over-WiFi and connect by IP |
| Disconnect device       | Drop a TCP-connected device                                    |

### Screen and media

| Option           | Action                                          |
|------------------|-------------------------------------------------|
| Screen recording | Record the device screen, pull it, then open it |
| Screen mirror    | Live mirror through `scrcpy`                    |
| Take screenshot  | Capture and pull a screenshot                   |
| View APK list    | List installed packages                         |

### Device control

| Option          | Action                          |
|-----------------|---------------------------------|
| Power off       | `adb shell reboot -p`           |
| Reboot device   | `adb shell reboot`              |
| Toggle Wi-Fi    | Enable or disable Wi-Fi         |
| Check storage   | Show disk usage                 |
| Start app       | Launch an app by package name   |
| Send SMS        | Send an SMS to a number         |
| Dump contacts   | Export the contact list         |
| Get device logs | Retrieve `logcat` output        |

### Applications

| Option      | Action                                        |
|-------------|-----------------------------------------------|
| Install APK | Install a local `.apk` (prompts for the path) |
| Delete APK  | Uninstall by package name                     |

### Files

| Option    | Action                                      |
|-----------|---------------------------------------------|
| Pull file | Copy a file from the device to this machine |
| Push file | Copy a file from this machine to the device |

---

## Output

* Captured screenshots and recordings are pulled into the current working
  directory and opened with the system viewer.
* Connection history is appended to `droidoverwatch/connection_log.txt`.

---

## Notes and limits

* All commands are quoted before reaching the shell, so a device serial,
  IP, path, or package name containing shell metacharacters cannot inject
  a command.
* Every command is bounded by a timeout, so an unroutable device address
  cannot hang the interface.
* A failed notification never aborts the device operation that triggered
  it.
* Concurrency safety is not claimed.
