# Brave Background Browser Rules

- When inspecting or interacting with tabs in the user's live signed-in Brave Browser, prefer the `brave-bg-browser` MCP tools over OS-level focus-stealing clicks (`peekaboo` foreground clicks or AppleScript tab switching) whenever `brave_bg_status` reports `extensionConnected: true`.
- Never switch the user's active tab or bring Brave to the foreground during routine reads, snapshots, clicks, fills, or screenshots.
- Never unmask or print secret values (`password` fields, API keys, webhook secrets) into tool outputs or chat logs.
- Detach the per-tab debugger (`brave_bg_detach_debugger`) when finished with a sensitive or long-running session so Brave's debugging bar stays clean.
