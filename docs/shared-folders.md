# Shared folders (virtio-fs)

The native VMM shares host directories with the guest through virtio-fs (one PCI device per share, FUSE
protocol 7.31 served from `crates/vc-whpx/src/virtio/fs.rs`). Settings, "Shared folders", or `vm.toml`:

```toml
[[share]]
tag = "projects"
path = 'D:\Projects'
readonly = false      # optional
```

Shares are attached at power-on (restart the VM after changing them).

## Linux guests

```sh
sudo mkdir -p /mnt/projects
sudo mount -t virtiofs projects /mnt/projects
```

Permissions are synthesized (directories 0755, files 0644, `.exe/.bat/.cmd/.com/.sh` 0755; read-only shares
drop the write bits) and everything belongs to the user who accesses it.

## Windows guests

Install the virtio-win guest tools with the **viofs** driver and [WinFsp](https://winfsp.dev), then start the
"VirtIO-FS Service" (`sc start VirtioFsSvc`); the share appears as drive `Z:`.

## Limits

* Symbolic links, junctions, hard links, device nodes, extended attributes and locks are not supported;
  reparse points on the host are hidden, so a share can never lead outside its folder.
* Names Windows cannot store (`: * ? " < > | \`, trailing dot or space, `CON`, `NUL`, ...) are refused.
* File I/O runs synchronously on the vCPU thread, like virtio-blk.
