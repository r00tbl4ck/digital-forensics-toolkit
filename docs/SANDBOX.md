# Preparing a VM sandbox for dynamic analysis

In **VM sandbox** mode the sample **really executes** inside a Windows virtual machine.

DFT controls the VM through libvirt (`virsh`) and the QEMU guest agent. It refuses to run until every blocking readiness check passes. To see them, use **Dynamic analysis → Check VM**.

If you do not want real execution, use **Emulation** mode instead. It needs no VM and nothing runs natively.

## 1. Use a dedicated VM, not your everyday one

Create a separate VM only for malware. Ransomware and worms (WannaCry, for example) encrypt files and spread over SMB.

A VM with any of the following must not be used:
- PCI or USB passthrough
- shared folders
- bridged networking
- your personal data

DFT blocks the first three automatically.

The easiest way is to clone an existing clean Windows VM while it is shut off:

```bash
virt-clone --connect qemu:///system --original "Windows 10" --name dft-sandbox --auto-clone
```

Then edit `dft-sandbox` in virt-manager:

- **Remove** all PCI/USB host devices and any *Filesystem* (shared folder) entries.
- Optional: remove the *Channel spice* (clipboard sharing). DFT only warns about it.

## 2. Isolated network

The readiness check accepts only libvirt networks **without a `<forward>` element**, or no network card at all. DFT can create a suitable network for you with **Dynamic analysis → Create isolated network…**. It always asks first and shows the XML.

To do it by hand:

```xml
<network>
  <name>dft-isolated</name>
  <bridge name='virbr-dft' stp='on' delay='0'/>
</network>
```

```bash
virsh -c qemu:///system net-define dft-isolated.xml
virsh -c qemu:///system net-start dft-isolated
virsh -c qemu:///system net-autostart dft-isolated
```

This network has no `<ip>` element, so the host has no address on it and there is no DHCP. The guest can reach nothing: not the host, not your LAN, not the internet.

In virt-manager, set the VM's network card to *Virtual network 'dft-isolated'*. A Windows guest with no DHCP gets a 169.254.x.x address. That is enough for pktmon to record the connection attempts the sample makes, which DFT reports as network IOCs.

`vm_allow_network` in Settings overrides this check. It asks for confirmation and is recorded in the audit log. **Don't enable it for worms or ransomware.**

## 3. Guest agent

DFT copies files and runs commands through the QEMU guest agent. No network connection or shared folder is used for this.

1. In virt-manager: *Add Hardware → Channel*. Choose name `org.qemu.guest_agent.0` and device type *UNIX socket*.
2. In Windows, install the guest agent (`qemu-ga-x86_64.msi`) from the [virtio-win ISO](https://github.com/virtio-win/virtio-win-pkg-scripts). Check that the *QEMU Guest Agent* service is running and set to *Automatic*.
3. From the host, check that it responds:
   ```bash
   virsh -c qemu:///system qemu-agent-command dft-sandbox '{"execute":"guest-ping"}'
   ```

## 4. Inside Windows (recommended)

- **Sysmon** gives the most detail about processes, files, registry and network activity.
  - Install it with a config such as SwiftOnSecurity's or Olaf Hartong's, e.g. `sysmon64 -accepteula -i sysmonconfig.xml`.
  - Without Sysmon, DFT still compares before and after snapshots of processes, services, scheduled tasks, autoruns, connections and files.
- **pktmon** is built into Windows 10 2004 and later and is used for the packet capture. Nothing needs installing.
- **Run as a user:** if you want the sample to run as a normal interactive user rather than SYSTEM, create a local user and set *Run as interactive user* in Settings. That user must be logged on when the snapshot is taken.
- **Lower Windows Defender's defences** (or disable it) if you want the sample to run instead of being quarantined. Only do this inside this VM.

## 5. Clean snapshot

Shut down Windows (or leave it running and logged on), then take the snapshot:

```bash
virsh -c qemu:///system snapshot-create-as dft-sandbox clean --description "DFT clean state"
```

A **running** (live) snapshot is fastest: revert takes seconds and the guest agent is already up. A snapshot of a shut-off VM also works; DFT starts the VM and waits for the agent.

## 6. Configure DFT

Go to **Settings → VM sandbox**:

| Setting | Example |
|---|---|
| libvirt connection | `qemu:///system` |
| VM name | `dft-sandbox` |
| Clean snapshot name | `clean` |
| Run time per sample | `120` |
| Capture network traffic | on |
| Collect Sysmon events | on |

Press **Check VM**. Every blocking line must show OK before VM mode can be selected.

## What a run does

1. Reverts to the clean snapshot (starting the VM if needed), waits for the guest agent and sets the guest clock to the host's time.
2. Copies the sample and a state-collection script into `C:\dft`, then records a baseline of processes, services, tasks, autoruns, connections and files.
3. Starts pktmon, then runs the sample:
   - EXE: directly as SYSTEM, or as the configured user through a one-off scheduled task
   - DLL: through `rundll32`
4. Waits for the configured run time, then stops the capture and converts it to pcapng. It then collects the after-state and the Sysmon events.
5. Copies the results and any new executable files out of the guest. They are stored as artefacts and never executed on the host.
6. **Always** reverts to the clean snapshot and powers the VM off, even if the run failed or was cancelled.

The results show:
- what changed and Sysmon events limited to the sample's process tree
- the pcap, analysed by `network.pcap`
- behavioural findings and IOCs

Each run is recorded in the audit log.

## Honest limitations

- VM mode has been tested end to end on a real Windows 10 guest set up exactly as above, but only with DFT's harmless test program, not with real malware yet. See [LIMITATIONS.md](LIMITATIONS.md).
- Malware that detects VMs may behave differently or do nothing.
- Malware that uses a guest-to-host escape is outside what any VM sandbox protects against. Keep the host patched.
