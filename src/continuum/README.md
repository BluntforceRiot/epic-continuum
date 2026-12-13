# Epic Continuum for Hermes

Keep a note for the next turn, even after you close and reopen the same session. Epic Continuum adds memory through Hermes hooks and works alongside your current memory provider. This package includes the engine. It needs Hermes 1.0.3 or later and has been tested on Linux.

## Try it

Enable Epic Continuum. Start a message with the phrase below and finish the turn.

> Remember this exactly: The demo project is called Copper Kite.

Reopen the same session and ask for the project name. Check important details against the original message. The model receives a limited excerpt and can still make mistakes.

## Choose what to keep

| Setting | Default | Effect |
| --- | --- | --- |
| Capture | `marked` | Saves user text beginning with `Remember this exactly:`. Use `turns` to save user and final assistant text, or `off` to stop new saves. |
| Recall | On | Includes saved material in later model requests. Switch it off to stop injecting excerpts. |
| Share marked notes | Off | Adds newly marked notes to a shared collection. When enabled, any session using this agent can receive them. Use this only for a single-user agent. |

The plugin skips missing session IDs, empty messages and individual messages larger than 8,192 UTF-8 bytes. It does not import prior chat history or separately record tool calls or results. Quoted tool output can still appear inside saved messages. Sharing leaves older session notes in place. Turning off sharing stops access to the shared collection until you enable it again.

## Storage and privacy

- Data stays in the active Hermes profile under `ctx.state.data_dir / "memory"`. This includes local SQLite data, indexes, sidecar files and job records. The plugin does not encrypt those files. Keep private keys, passwords and sensitive material out of saved messages.
- The pre-call hook adds up to 6,000 characters of excerpts plus a short label to the model context. Your configured model provider can see them, including a remote provider. The post-call hook handles capture. Saved text is labeled as historical material. Review remembered instructions before relying on them.
- Under the shipped defaults the adapter makes no independent network or model requests, sends no telemetry, requires no credentials, runs no shell commands and exposes no model tools. It leaves existing MCP stores separate.
- Disabling capture or recall does not erase stored notes. To remove this plugin's archive, disable the plugin, stop Hermes and verify the exact plugin data directory for that profile before removing only its `memory` folder. Hermes transcripts, backups and material already sent to a provider have separate retention policies.

## Background work

The `continuum-workers` idle task runs one locked pass for Scribe, Librarian and Archivist when the host runs its idle scheduler. The first pass is eligible after five minutes of inactivity. Later passes can run at most once an hour. Each pass handles up to 50 queued jobs plus maintenance. Work can wait while Hermes is closed or busy. An empty store needs no work. There is no separate always-on process.

On POSIX systems the engine opens SQLite through `/dev/fd` using a descriptor it already holds. This keeps the catalog pinned across namespace changes without inspecting other processes. On Linux, `/dev/fd` normally resolves through the kernel's procfs descriptor namespace; the engine still accesses only its previously opened descriptor.
