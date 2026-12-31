# Examples

Runnable programs to start from. Each is one `main.go` that uses only the
public API.

The first thirteen are self-contained: they start an outstation and a
master in one process, connected on loopback, so `go run` shows the whole
exchange and there is nothing to set up. Each checks what it got and exits
non-zero when that is not what it expects.

| Example | Shows | Run |
|---------|-------|-----|
| [quickstart](quickstart/main.go) | The smallest complete outstation and master: a database with three points, `Dial`, `IntegrityPoll` | `go run ./examples/quickstart` |
| [commands](commands/main.go) | Select-before-operate and direct operate of a CROB, a trip, a set-point, a no-ack control, a refusal as `*dnp3.CommandError`, and the outputs read back | `go run ./examples/commands` |
| [events](events/main.go) | Event classes, a batch reported in one unsolicited response, a deadband, the master's startup sequence | `go run ./examples/events` |
| [files](files/main.go) | File transfer: `FSFileServer` over an `fs.FS`; `ListDirectory`, `ReadFile`, `FileInfo` | `go run ./examples/files` |
| [secure](secure/main.go) | Secure Authentication v5: the session key change under an update key, challenged controls, aggressive mode, the outstation's security statistics, and a master with the wrong update key refused | `go run ./examples/secure` |
| [dialout](dialout/main.go) | The dual end point: the outstation connects out to its master (`DialAndServe`), which waits for it (`client.Accept`), and reconnects after a loss | `go run ./examples/dialout` |
| [observability](observability/main.go) | `slog` logging and metrics on both sides (`client.WithMetrics`, `server.WithMetrics`), a state handler, retries, reconnect and a periodic poll | `go run ./examples/observability` |
| [dualendpoint](dualendpoint/main.go) | The master's dual end point (`client.WithDualEndpoint`): it dials the outstation, and once the outstation cannot be reached, takes the connection the outstation establishes (`DialAndServe`), after checking its address | `go run ./examples/dualendpoint` |
| [tls](tls/main.go) | TLS with mutual authentication: certificates of a test CA made in memory, the outstation on `tls.NewListener`, the master with `client.WithTLS`; a master without a certificate refused | `go run ./examples/tls` |
| [udp](udp/main.go) | DNP3 over UDP: `Server.ServeUDP`, the master with `client.WithStream(client.UDP(addr))` | `go run ./examples/udp` |
| [stream](stream/main.go) | A byte stream the application opens, as a serial port would be: `Server.ServeConn` and `client.WithStream` over the two ends of a pipe | `go run ./examples/stream` |
| [group](group/main.go) | Two outstations behind one port, by link address (`server.NewGroup`) | `go run ./examples/group` |
| [sync](sync/main.go) | `Client.Sync`: after `Dial`, wait until the `Handler` has the startup sequence's integrity poll, without a poll of its own | `go run ./examples/sync` |

The last two are an outstation and a master as separate programs, for
trying the library against something else: another implementation, a
simulator, a device.

| Example | Shows | Run |
|---------|-------|-----|
| [server](server/main.go) | An outstation with binary and analog inputs, a counter with its frozen counter, a controllable breaker, periodic updates and unsolicited responses | `go run ./examples/server -addr :20000 -address 10` |
| [client](client/main.go) | Connect, the startup sequence, time synchronization when the outstation asks for it (NEED_TIME), optionally latch a binary output, then print everything the outstation reports | `go run ./examples/client -addr 127.0.0.1:20000 -operate 0` |

Both take `-debug` to log every frame and fragment. The client's `-for`
stops it after a while and fails it unless the outstation answered and
reported events.

`make build` compiles all of them to `bin/example-<name>`; `make examples`
runs the self-contained ones, then the client against the server
(`-for 3s -operate 0`), which is also how CI keeps them working.

## Where to go from each

- An outstation of your own: start from **quickstart**, add a control
  handler as in **commands**, report changes as in **events**.
- A master of your own: **client** for the shape of the program,
  **observability** for the options a long-running one needs.
- Another transport: **tls**, **udp**, **stream** (serial); an outstation
  behind a firewall: **dialout** and **dualendpoint**; several outstations
  on one port: **group**.
- A master that keeps a process image from its `Handler`: **sync**.
