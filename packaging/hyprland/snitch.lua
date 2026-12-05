-- snitch for Hyprland in the Lua syntax: for 0.57 and later, which read only
-- Lua; 0.55 and 0.56 read either syntax. Before 0.57 use snitch.conf.
--
-- Include this file once, from ~/.config/hypr/hyprland.lua:
--   pcall(require, "/usr/share/snitch/hyprland/snitch")
-- Every Hyprland session after that starts the question watcher. pcall keeps
-- the rest of your configuration running if this file is gone, for example
-- after the package is removed (a plain require would stop it). This file is
-- replaced on package upgrades: to change it, copy it into ~/.config/hypr/
-- and pcall-require your copy instead.

-- The terminal that shows a question. It must give its window the class
-- snitch-ask, because the window rule below floats and centres that class.
-- foot sets the class with --app-id. To use another terminal, change this
-- line to that terminal's command with its option for the window class
-- (on Wayland: the app id), followed by the option that runs a command, if
-- the terminal needs one.
local snitch_ask_terminal = "foot --app-id=snitch-ask -e"

-- The terminal for the terminal UI, an ordinary window.
local snitch_ui_terminal = "foot -e"

-- Start the watcher with the session. When a connection waits for the
-- operator's decision, it opens `snitch ask` in the terminal above.
hl.on("hyprland.start", function()
    hl.exec_cmd("/usr/bin/snitch watch -terminal " .. snitch_ask_terminal)
end)

-- The tray. The question needs no tray; enable these lines only if your bar
-- hosts a system tray (Waybar's "tray" module does).
-- hl.on("hyprland.start", function()
--     hl.exec_cmd("/usr/bin/snitch tray")
-- end)

-- SUPER+N: show the oldest pending question. SUPER+SHIFT+N: the terminal UI.
-- Hyprland's example configuration binds neither key.
hl.bind("SUPER + N", hl.dsp.exec_cmd(snitch_ask_terminal .. " /usr/bin/snitch ask"))
hl.bind("SUPER + SHIFT + N", hl.dsp.exec_cmd(snitch_ui_terminal .. " /usr/bin/snitch"))

-- Float question windows and centre them on the monitor.
hl.window_rule({
    name = "snitch-ask",
    match = { class = "^(snitch-ask)$" },
    float = true,
    center = true,
})
