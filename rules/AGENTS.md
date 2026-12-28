# Apature SysGraf Context Preferences

- Prefer `get_web_overview` for initial repository orientation, `search_web` for codebase discovery, and `read_exact_span` for targeted line verification before editing.
- When calling `get_web_overview`, `search_web`, `read_exact_span`, or `upsert_web_delta`, pass `root` set to the active workspace root path so the shared plugin automatically targets and indexes the active project.
- After editing code or documentation, prefer calling `upsert_web_delta` in the same turn to update summaries, invariants, and semantic edges.
- This is a soft preference, not a restriction: native file-edit, file-read, and search tools remain fully available whenever needed (including for applying edits, inspecting untracked or unsupported files, or when the MCP server is unavailable).
