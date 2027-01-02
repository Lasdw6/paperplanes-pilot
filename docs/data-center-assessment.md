
# Check a data center server

Run `sudo pilot assess` for a local report. Add `--json` for the machine-readable report or `--hide-image-names` to replace image names with stable labels for this offline report. Pilot also uses these labels for image references outside its catalogue of known public repositories. The local check works offline and does not need a Paperplanes account.

To connect, open **Servers**, choose **Add servers**, then choose **Data center**. Run the command the Console gives you. The command checks the archive against the SHA-256 in the command. Pilot shows the report and asks whether to connect. Compare the six words on the server with the words in the Console. Use `--code-stdin --yes` in automation to pass the code without putting it in the command arguments or shell history.

Other local users may see a code passed on the command line in process listings, and sudo may log it. The code expires and has a limited number of uses. A separate gateway requires the exact URL in `--gateway wss://host/path`. If Pilot rejects the gateway, verify the URL with your Console owner and retry with the same code and the exact gateway URL.

The Console fills in the values in this command. The temporary download folder is removed when the command exits.

```sh
( d=$(mktemp -d) && trap 'rm -rf "$d"' EXIT && trap 'exit 130' INT && trap 'exit 143' TERM && trap 'exit 129' HUP && curl -fsSL --proto '=https' '<archive URL>' -o "$d/pilot.tar.gz" && echo '<sha256>  '"$d/pilot.tar.gz" | sha256sum -c --quiet - && tar -xzf "$d/pilot.tar.gz" -C "$d" && sudo "$d/pilot-linux-x86_64/pilot" connect --console '<origin>' --code='<code>' )
```

Pilot checks the operating system, CPU, KVM, memory, disk layout, network settings and the sandbox software it can identify. A connected check also tests access to the Console, gateway and Pilot release host. Disk speed is not measured. Network link speed is left blank when the driver does not report it. A container resource limit is left blank when its cgroup says it is unlimited. Sandboxes need a whole, empty NVMe drive or SSD of their own. The check accepts only drives that setup can use. A free partition is not enough, and neither are hard disks, USB drives, network storage, volumes of a RAID controller, drives in a software RAID or LVM, or an NVMe drive that is connected through more than one controller. Hosting providers often put all drives into one software RAID. In that case, install Ubuntu again on one drive, without RAID, and leave another drive empty. Setup erases everything on the drive that you approve. The check only looks for known signatures and at a few places on the drive, so it can't tell whether old data is left. Make sure that nothing on it is needed, and leave it unused until setup is done. Capacity is an estimate for a dedicated fresh installation and each sandbox type is counted on its own. The estimate excludes reserved huge pages and budgets both fully written sandbox files and the runtime's worst-case admission charge.

The root collector runs for one assessment at a time. The unprivileged service starts it through a local socket dedicated to this collector. It sends counts, sizes, limits, software labels and versions, and hardware details such as the CPU model, disk model, and kernel release. Hardware labels keep their original text when it is short, printable, and safe to report. Pilot displays withheld labels as “Not reported.” It compares labels with locally read serial numbers, UUIDs, asset tags, the hostname, and MAC addresses. These identifiers stay on the server. Pilot uses aliases for the hostname, disks, partitions, and private image references. Connected aliases stay the same across reports, restarts, and certificate renewals. Removing Pilot and connecting again creates new aliases. The key used to create these aliases stays on the server. Pilot shows selected public repositories from Docker Hub, GHCR, Quay, Public ECR, Kubernetes Registry, GCR, Microsoft Container Registry, and E2B. It keeps plain version tags and a short list of tags such as `latest` and `alpine`. It drops other tags and digests. All other image references use aliases. It reads local runtime metadata through list and version requests. Some replies include commands, labels and mounts. Pilot discards those fields without storing or sending them. It does not query the Kubernetes API or read Kubernetes credentials. It does not read process arguments, environment files, container logs, workloads, or volume contents. Exact IP and MAC addresses and disk serial numbers are not sent.

Pilot only queries Docker or Podman when its service is already running. If the service stops just before a request, systemd may start it again.

Pilot keeps the client key on this server. The connected Pilot can return its own version and run this same check again. It cannot install the Paperplanes runtime or manage sandboxes. Pilot connects out to the Console gateway, so the host needs no inbound connection.

Choose **Disconnect** in the Console and run `sudo pilot disconnect --remove` on the server. The command removes this Pilot's files, units and local service account. It reports any customer systemd override folder, replacement Pilot binary, or account used by a normal installation that it preserves. Log entries stay in the server's own journal.

## After an approved install

**Certificate.** Replace `/etc/paperplanes/datacenter-tls/fullchain.pem` and `privkey.pem` with the renewed files at the same paths. Pilot checks them within about 15 seconds and then loads them without dropping connections. If the new files do not match the hostname, the chain or each other, the old certificate stays in use. `sudo journalctl -u pilot-datacenter-install` shows the reason.

**Internet access.** With internet access on, sandboxes cannot reach this server's private, local or metadata addresses, or any network the server reaches without its default gateway. They can reach your own public addresses that go through the default gateway. Turn internet access off, or block those addresses on your network, if that matters.

Setup needs a server without a firewall of its own. If you turn on ufw afterwards, it blocks sandbox internet access and new connections to this server. Allow both with `sudo ufw allow 443/tcp` and `sudo ufw route allow in on ppv+`. The second rule does not open private, local or metadata addresses, or other sandboxes. Pilot never changes your firewall.

Software that adds a network to this server after setup, such as Docker, also turns sandbox internet access off, because the new network was not part of your approval. To get it back, remove that software and its network, and restart the server if needed. `sudo pilot status` shows the reason.

**Stopped installs.** An approval can start formatting for 24 hours. After that, remove the install and approve a new plan.

**Removal.** Delete the sandboxes first. Then choose **Remove server** in the Console, or run `sudo pilot datacenter-remove --plan-sha256 <digest>` on the server. The disk is emptied and unmounted. Ubuntu packages, your certificate files and any file you changed stay, and the command lists the changed ones. An edited Pilot service or settings file also stays, but the service is stopped and its keys are deleted. IPv4 forwarding is turned off again unless other software on the server uses it or may use it.

If removal keeps reporting `drain cleanup_unconfirmed`, a virtual machine may still be running that the runtime cannot end. Restart the server. Removal then continues by itself. If a sandbox folder is damaged, the command also shows its path. After the restart, move that folder to another disk or delete it.

If the sandbox disk is broken or gone, removal waits with `disk_mount_failed`. Connect the disk again, or run `sudo pilot datacenter-remove --plan-sha256 <digest> --disk-lost`. This removes everything else, including the records of sandboxes that were on the disk. It never writes to the disk, and it refuses while the disk still works.

After a removal the server stays connected until the Console has saved the result, for up to 24 hours that it is on. No sandbox service is left for that connection to control, and its keys are deleted when the wait ends. `sudo pilot status` says when it is still waiting. To end it earlier, run `sudo pilot disconnect --remove`. The Console may then still show the server as being removed.

To set the same server up again, run the new command from the Console. It replaces the old connection once the Console has saved the removal. If the power fails while it runs, run the same command again. Until then, disconnect the server first.

Before you install again or disconnect the server, move or delete the files that stayed, including everything in `/etc/pilot`. Setup refuses to start while they are there, before it touches the disk. `sudo journalctl -u pilot-datacenter-install` names them. To use the same disk again, also clear its empty filesystem.

Do not run the standalone `install.sh` or `paperplanes-uninstall` on this server. Both refuse, because they would break the protection of the disk and the network.
