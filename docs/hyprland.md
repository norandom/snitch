# Terminal questions on Hyprland

Install `snitch` and `snitch-hyprland` at the same version. The latter supplies
examples under `/usr/share/snitch/hyprland/`. The examples use `foot`, which you
can install separately. Only the operator can answer a question. You can read
the connection details as any user with access to the daemon.

## Start with the session

Choose **one** include matching your configuration. For the classic syntax
(0.53 through 0.56), put this line in `~/.config/hypr/hyprland.conf`.

```ini
source = /usr/share/snitch/hyprland/snitch.conf
```

For Lua (0.57 and later), put this line in `~/.config/hypr/hyprland.lua`.

```lua
pcall(require, "/usr/share/snitch/hyprland/snitch")
```

At the next login the snippet starts a single watcher. It opens one centred,
floating terminal at a time. **Super+N** asks about the oldest pending connection
in the last 15 minutes. **Super+Shift+N** opens the connection overview.

To try the watcher without restarting your session, run

```sh
snitch watch -terminal foot --app-id=snitch-ask -e
```

Everything after `-terminal` is part of the command. The watcher appends
`snitch ask` and a lookup key. Choose a terminal that waits for the child and
returns its exit code. The window rule matches the app ID `snitch-ask`.
To change the terminal or bindings in the snippet, copy it into your own
configuration directory and include the copy so upgrades preserve your edits.

## Answer a question

Check the program, destination, port, verdict and process trace. The first
600 ms of key presses are ignored to avoid answering while typing elsewhere.

| Key | Effect |
|---|---|
| `x` | Block the address for this program, protocol and port. |
| `X` | Block temporarily, by default for 15 minutes. Requires daemon 1.4.0 or later. |
| `Esc` | Leave the rules alone. The watcher snoozes this question for 10 minutes by default. |

The current daemon does not enable allow keys. A refused write leaves the
question open with the reason. A rule added elsewhere can close the question.
The connection shown already received its verdict. A new rule affects future
connections. Neither command changes the default mode.

Without the snippets, `snitch watch` has no default terminal. Configure one in
`~/.config/snitch/config.toml` or use the command above. Command-line arguments
override the list in this file. No shell expansion takes place.

```toml
terminal = ["foot", "--app-id=snitch-ask", "-e"]
temporary = "15m"
snooze = "10m"
```

If the terminal fails to open, check the watcher's stderr and run `snitch ask`
in an existing terminal. The watcher waits for the daemon after a disconnect.
You can also use `snitch ask` without a watcher.

## Waybar and the optional tray

Add the following fields to your Waybar configuration, merging any existing
lists. The status module works alone.

```json
{
  "include": ["/usr/share/snitch/hyprland/waybar-snitch.jsonc"],
  "modules-right": ["custom/snitch", "tray"]
}
```

If your bar hosts a tray, uncomment the `/usr/bin/snitch tray` startup in your
copy of the snippet to show the icon and menu. Omit the tray module otherwise.
The status module, overview and terminal questions work without a tray host,
KDE or a notification server.
