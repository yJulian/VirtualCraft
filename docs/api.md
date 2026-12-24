# VirtualCraft local API

A stable, local-only API for scripts and tools: JSON-RPC 2.0, one message per
line, over a **named pipe (Windows)** or a **Unix socket (Linux)**. There is no
TCP listener.

```
virtualcraft-cli api serve                         # run the server (Ctrl+C stops it; VMs keep running)
virtualcraft-cli api call vm.list                  # small client
virtualcraft-cli api call vm.get '{"vm":"web"}'
echo '{"name":"t","disk_size":"8G"}' | virtualcraft-cli api call vm.create -
```

The server is the same code as the CLI: `vm.create`, `vm.update`, `vm.delete`,
start/stop, snapshots … call the library functions the CLI calls. It keeps no
state of its own about VMs: every request reads the library from disk and asks
the VM processes, so a GUI or CLI running at the same time causes no conflict.
Stopping the server never stops a VM (VMs are separate processes).

Protocol version: **1.0** (`api.version`). The major number changes when
something breaks; new methods, parameters, result fields, event types and error
codes may appear within a major version, so clients ignore what they do not
know.

## Contents

- [Transport and access](#transport-and-access)
- [Protocol](#protocol)
- [Errors](#errors)
- [Addressing VMs and snapshots](#addressing-vms-and-snapshots)
- [Jobs](#jobs)
- [Methods](#methods)
- [Events](#events)
- [Secrets and paths](#secrets-and-paths)
- [Examples](#examples)

## Transport and access

| | Windows | Linux |
|---|---|---|
| Endpoint | `\\.\pipe\virtualcraft-api-<user SID>` | `$XDG_RUNTIME_DIR/virtualcraft/api.sock` (without it `/tmp/virtualcraft-<uid>/api.sock`) |
| Access | security descriptor with only the current user's SID (`D:P(A;;GA;;;<SID>)`); remote clients rejected (`PIPE_REJECT_REMOTE_CLIENTS`) | socket mode `0600` in a directory of mode `0700` owned by the user; the peer's uid is checked on every connection |
| Name squatting | the first pipe instance is created with `FILE_FLAG_FIRST_PIPE_INSTANCE`: if the name is taken the server refuses to start; the client opens the pipe with `SECURITY_IDENTIFICATION` (the server cannot impersonate it) and checks that the serving process belongs to the same user | the server refuses a directory that is not private; the client checks the directory and the peer's uid |
| Handles | not inheritable: VM processes started by the server do not keep connections alive | close-on-exec |

`--endpoint <name|path>` (or `VIRTUALCRAFT_API_ENDPOINT`) overrides the
endpoint for `api serve` and `api call`, e.g. for several libraries
(`VIRTUALCRAFT_HOME`). On Windows a name without `\\.\pipe\` is prefixed.

One server serves one library: the default library, or the one selected by
`--home` / `VIRTUALCRAFT_HOME` when the server starts.

Without anybody signed in the API is served by the headless service (`virtualcraft-cli service run`, a Windows service or
a systemd user unit; see [Headless service](technical.md#headless-service)). It is the same server, library and endpoint rules;
the service runs as the user, so the user's own programs reach it.

## Protocol

* UTF-8, one JSON object per line (`\n`, a preceding `\r` is ignored). Blank
  lines are ignored.
* JSON-RPC 2.0 with **named parameters** (`params` is an object). Requests
  without `id` are notifications and get no answer. Batches (arrays) are not
  supported.
* Unknown parameters are rejected (`invalid_params`), which catches typos.
* Limits: a message is at most **1 MiB** (larger: error, then the connection is
  closed); **16** connections at the same time (the 17th gets
  `too_many_connections` and is closed); a message that is not completed
  **10 s** after its first byte is answered with `invalid_request` and the
  connection is closed. An idle connection is fine. Requests of one connection
  are answered in order; use several connections for parallel calls.
* The server sends **notifications** `{"jsonrpc":"2.0","method":"event","params":{...}}`
  to connections that subscribed (see [Events](#events)); a client reads lines and
  tells answers (with `id`) from events (`"method":"event"`).

```
-> {"jsonrpc":"2.0","id":1,"method":"api.version"}
<- {"jsonrpc":"2.0","id":1,"result":{"protocol":"1.0","major":1,"minor":0,"server":"virtualcraft 0.1.0","capabilities":{"methods":[...],"jobs":true,"events":true,"max_message_bytes":1048576,"max_connections":16}}}
```

## Errors

`error` has `code` (number), `message` (text for humans, may change) and
`data.name` (the stable symbolic name). Numbers and names never change.

| code | name | meaning |
|---:|---|---|
| -32700 | `parse_error` | not UTF-8 / not JSON |
| -32600 | `invalid_request` | not a valid request; message too large; message not completed in time |
| -32601 | `method_not_found` | unknown method |
| -32602 | `invalid_params` | missing, unknown or invalid parameter (also invalid paths) |
| -32603 | `internal_error` | bug in the server |
| 1001 | `vm_not_found` | no VM with this ID / name |
| 1002 | `vm_ambiguous` | the name belongs to several VMs; the message lists their IDs |
| 1003 | `invalid_state` | the VM (or job) is in the wrong state: starting a running VM, deleting or reconfiguring a running VM, pausing a stopped one … |
| 1004 | `confirmation_required` | `vm.delete` without the right `confirm` |
| 1005 | `job_not_found` | unknown job (finished jobs are forgotten after 100 newer ones or a server restart) |
| 1006 | `not_cancellable` | the job cannot be cancelled |
| 1007 | `snapshot_not_found` | no such snapshot, or the name is ambiguous |
| 1008 | `busy` | another operation of this VM is in progress (synchronous methods), or too many jobs |
| 1009 | `too_many_connections` | connection limit reached |
| 1010 | `timeout` | a wait ended: e.g. the guest did not shut down in `timeout_secs` |
| 1011 | `failed` | the operation itself failed; `message` has the library's explanation (same text the CLI prints) |
| 1012 | `tpm_locked` | the VM's TPM state is encrypted and this account cannot open it. The API never takes or asks for a passphrase and never starts the VM with a new TPM: unlock it with the CLI or the app (not supported by the API yet) |

## Addressing VMs and snapshots

* `"vm"`: the VM's **ID** (UUID, as in `vm.list`), or its **name** if exactly one
  VM has it (case-insensitive). Several VMs with that name: `vm_ambiguous`. ID
  prefixes and bundle paths are not accepted.
* `"snapshot"`: the snapshot's ID, or its exact name if unique.

## Jobs

Operations that can take long return a **job** instead of blocking:
`vm.create`, `vm.delete`, `vm.start`, `vm.stop`, `snapshot.create`,
`snapshot.restore`, `snapshot.delete`. Obvious mistakes (unknown VM, wrong state,
invalid parameters) are still reported immediately as errors.

```json
{"job":"3f2a…","method":"vm.start","vm":"<id>","state":"queued","cancellable":false,
 "progress":null,"result":null,"error":null,"created":"…","finished":null}
```

* `state`: `queued` (waiting for other operations on the same VM — jobs of one
  VM run one after the other), `running`, `succeeded` (`result` is set),
  `failed` (`error` has the same shape as a JSON-RPC error), `cancelled`.
* Add `"wait": true` to a job method to get the finished job in the answer
  (the connection is blocked meanwhile; the client's timeout applies).
* `job.get {"job", "wait_ms"?}` returns the job; with `wait_ms` (max 300000) it
  waits until the job has finished or the time is up.
* `job.cancel {"job"}`: possible while a job is `queued` (any kind), and for a graceful
  `vm.stop` while it waits for the guest (the shutdown request that was already
  sent stays). Other running jobs answer `not_cancellable` – a start, snapshot
  or delete is not interrupted half way.
* `job.list` lists the known jobs. Jobs live in the server's memory only.
* Progress: `job.progress` events with a short stage text.

## Methods

Parameters marked `?` are optional. Results are objects.

### `api.version`
`{}` → `{protocol, major, minor, server, capabilities:{methods[], jobs, events, max_message_bytes, max_connections}}`

### `host.info`
`{}` → `{version, os, arch, library:{path, portable, vm_directory}, host_cpus, backends:[{id, name, version, ready, detail, accelerators:[{name, available, detail}]}], cpu_models:[{id, label, available, missing[]}]}`

### `vm.list`
`{group?, tag?}` → `{vms:[VM], unavailable:[{path, error}]}`

A **VM** summary: `{id, name, state, state_detail, os, cpus, memory_mib, backend, group, tags, path, guest_crash}`.
`state` is one of `stopped`, `starting`, `running`, `paused`, `error`, `unknown`.
`guest_crash` is `null`, or the crash the guest system reported since the last start:
`{time, dumping, action, rebooted}`.

### `vm.get`
`{vm}` → the summary plus `config` (the VM's settings as in `vm.toml`, **without
secrets**; `config.vnc.password_set` tells whether a VNC password exists),
`tpm` (`enabled`, `state.encryption`: `none`, `encrypted` [with `passphrase`, `account_store`], `interrupted`, `unknown`), `runtime` (`null` or `{backend, pid, accelerator, started, serial, vnc, sandbox, large_pages}`;
`vnc` is `host:port`, never with a password; `sandbox` is `null` or `{mode, layers:[{name, active, detail}]}`,
the restrictions of the VM process as it finds them itself, see "Sandbox" in technical.md; `large_pages` is `null` or `{mode, active, detail}`) and `problems` (what would keep it
from starting).

### `vm.create` (job)
`{name, os?, cpus?, memory_mib?, disk_size?, disk_format?, iso?, kernel?, initrd?, cmdline?, firmware?, headless?, backend?, gpu?, cpu_model?, cpu_pinning?, nested?, cpu_limit?, large_pages?, disk_limit?, video?, accel3d?, monitors?, tpm?, network?, network_name?, forwards?, wait?}`

Defaults are those of `virtualcraft-cli create`. `disk_size` is bytes or a
string such as `"32G"` (0: no disk; default 16 GiB, VHDX). `forwards` is a list of
`{"protocol":"tcp","host_port":2222,"guest_port":22}`. `os`, `firmware`,
`backend`, `network` … use the CLI's ids (`linux`, `uefi`, `user`, …). `disk_limit` is
`{"bytes_per_sec":52428800,"iops":500}` for the new disk. The VM is
always created in the library's VM directory. Result of the job:
`{vm: VM, notes:[text]}`. The TPM state of a new Windows
VM with a TPM stays plain, because the API takes no passphrase (see below); `notes` then says how to encrypt
it (`virtualcraft-cli tpm encrypt`, or Settings > TPM in the app) before the first start.

### `vm.update`
`{vm, set:{…}}` → `{vm: VM, notes, warning}`. `set` may contain: `name, cpus,
cpu_model, cpu_pinning, nested, cpu_limit (percent of the vCPUs, 10 to 100 = no limit),
large_pages (`off`, `auto`, `require`), disk_limits, memory_mib, iso, no_iso, kernel, initrd, cmdline,
backend, gpu, video, accel3d, monitors, tpm, audio_input, enlightenments,
rng, vsock, guest_crash (`report`, `pause`, `power-off`, `off`), secure_boot, balloon, balloon_auto, balloon_min_mib, headless, graphical,
network, network_name, vnc, vnc_listen, vnc_port, vnc_password (write-only),
group, tag (comma separated), autostart, autostart_delay, autostart_order,
on_host_shutdown, sandbox (`auto`, `strict`, `off`), serial_open, auto_snapshot, auto_snapshot_hours, auto_snapshot_keep`. `disk_limits` is a list of
`{"disk":0,"bytes_per_sec":52428800,"iops":500}` (disk index from 0; 0 or left out: no limit; disks
not listed keep theirs). Only labels and policies (group, tags, autostart, auto snapshots …) and `cpu_limit` can change while the
VM runs; everything else needs it powered off (`invalid_state`), exactly like
`virtualcraft-cli set`. A rejected change leaves the VM untouched. If VNC is enabled
without a password, one is generated and **not** returned: set your own with
`vnc_password`. An empty `vnc_password` on a loopback address is accepted with a warning in `notes` (every program and
user of the computer can control the VM); on any other address it is refused.

### `vm.delete` (job)
`{vm, confirm, delete_files?, wait?}` – `confirm` must be the VM's full ID,
otherwise `confirmation_required`. A running VM is refused (`invalid_state`).
Without `delete_files` (default `false`) the VM only leaves the library and its
files stay.

### `vm.start` (job)
`{vm, wait?}` → job result `{state, backend, warning, vnc}`. Takes the automatic
"before start" snapshot like the CLI; a failed one is `warning`.

### `vm.stop` (job)
`{vm, force?, timeout_secs?, wait?}`. Graceful (default): requests a guest
shutdown (ACPI power button) and the job succeeds when the VM has stopped,
`timeout` after `timeout_secs` (default 120, max 3600; the guest needs ACPI
support or an agent to react). `force: true` powers off at once.
Result: `{state:"stopped", forced}`.

### `vm.pause`, `vm.resume`, `vm.reset`
`{vm}` → `{state}`. Synchronous. Pause needs a running VM, resume a paused one,
reset a running or paused one (`invalid_state` otherwise).

### `snapshot.list`
`{vm}` → `{snapshots:[{id, name, created, parent, live, auto, current}], current}` in tree order.

### `snapshot.create` (job)
`{vm, name?, wait?}` → `{snapshot}`. On a running VM (native backend) the
snapshot is live and includes memory; otherwise the VM must be stopped.

### `snapshot.restore`, `snapshot.delete` (jobs)
`{vm, snapshot, wait?}` → `{snapshot: id}`. The VM must be stopped. A live snapshot whose
machine state cannot belong to a VM with an encrypted TPM state (replaced, of another VM) is
not restored; one that is damaged fails `vm.start`, which then changes nothing.

### `events.subscribe`, `events.unsubscribe`
See below. `job.get`, `job.list`, `job.cancel`: see [Jobs](#jobs).

## Events

`events.subscribe {topics?}` → `{subscribed:true, topics, vms:[{id,name,state}]}`.
The `vms` list is the state at the moment of subscribing; events follow without
a gap. `topics` filters by prefix of the event type (`["vm"]`, `["job.finished"]`);
none means everything. Events are sent as
`{"jsonrpc":"2.0","method":"event","params":{"type", "time", "seq", …}}`:

| type | fields | when |
|---|---|---|
| `vm.state` | `vm, name, state, previous` | a VM changed its state – however it happened (API, GUI, CLI, guest) |
| `vm.created`, `vm.deleted` | `vm, name` | the library gained / lost a VM (also from GUI/CLI) |
| `vm.updated` | `vm, name` | `vm.update` through the API (changes made elsewhere are not reported) |
| `job.created` | `job, method, vm` | |
| `job.progress` | `job, progress` | stage text |
| `job.finished` | the job object | success, failure or cancellation |

`vm.state` and `vm.created/deleted` come from checking the VM states about once
per second while somebody is subscribed (and right after a job ends), so they
can be a second late and a state that came and went within a second is missed.
A subscriber that does not read fast enough is disconnected, never waited for.

## Secrets and paths

* The VNC password and any other secret never appear in results, events or
  logs; the server does not log requests. `vnc_password` can be written only.
* Paths from a client (`iso`, `kernel`, `initrd`) must be **absolute**, must
  exist as files and must not be device paths; relative paths would depend on the
  server's working directory. (The CLI resolves relative paths against its own.)
* The server refuses to run elevated (administrator) on Windows: the pipe admits every process of the user, so an elevated server would give non-elevated programs administrator rights. This check could not be exercised without a UAC prompt.
* A client can do what the user can do – the API is not a security boundary
  against processes of the same user, only against other users and the network.

## Examples

PowerShell (Windows):

```powershell
$p = New-Object System.IO.Pipes.NamedPipeClientStream('.', "virtualcraft-api-$([Security.Principal.WindowsIdentity]::GetCurrent().User.Value)", 'InOut')
$p.Connect(3000)
$w = New-Object IO.StreamWriter($p); $r = New-Object IO.StreamReader($p)
$w.AutoFlush = $true
$w.WriteLine('{"jsonrpc":"2.0","id":1,"method":"vm.list"}')
$r.ReadLine()
```

Python (Linux, standard library):

```python
import json, os, socket
s = socket.socket(socket.AF_UNIX); s.connect(os.environ["XDG_RUNTIME_DIR"] + "/virtualcraft/api.sock")
f = s.makefile("rw", newline="\n")
def call(method, **params):
    f.write(json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}) + "\n"); f.flush()
    r = json.loads(f.readline())
    if "error" in r: raise RuntimeError(r["error"])
    return r["result"]
print([v["name"] for v in call("vm.list")["vms"]])
```

Create, start, snapshot, stop and delete a VM with the CLI client:

```
virtualcraft-cli api call vm.create '{"name":"demo","memory_mib":512,"disk_size":"8G","iso":"D:\\iso\\alpine.iso","wait":true}'
virtualcraft-cli api call vm.start  '{"vm":"demo","wait":true}'
virtualcraft-cli api call snapshot.create '{"vm":"demo","name":"clean","wait":true}'
virtualcraft-cli api call vm.stop   '{"vm":"demo","wait":true}'
virtualcraft-cli api call vm.delete '{"vm":"demo","confirm":"<id from vm.list>","delete_files":true,"wait":true}'
virtualcraft-cli api call events.subscribe --follow       # prints state changes until Ctrl+C
```

`api call` prints the result as JSON; an error answer goes to stderr as
`{"code","name","message"}` with exit code 1. `-` as parameters reads the JSON
from stdin; `--timeout <secs>` (default 3600) limits the wait for the answer.
