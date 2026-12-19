<p align="center">
  <img src="resource/app-icon.svg" width="72" height="72" alt="">
</p>

<h1 align="center">JustConnect</h1>

<p align="center"><strong>Connect to campus. Keep your network.</strong></p>

<p align="center">
  An open-source aTrust client for Windows, macOS, and Linux.
</p>

<p align="center">
  <a href="https://github.com/wtalioy/JustConnect/releases">Download</a>
  · <a href="#get-started">Get started</a>
</p>

## Features

### Keep the rest of your network running intact.

- **Browse as usual.** Campus traffic goes through your school’s gateway. Other traffic keeps using your existing network setup.
- **Clash coexistence.** JustConnect follows changes to Clash’s system proxy and TUN settings. You can keep Clash running when you connect.
- **Stay direct on Tailscale.** Avoid forcing an existing direct tailscale connection through a relay.

### Sign in once. Reconnect in a click.

When **Remember authentication** is enabled and secure storage is available, click **Connect** to reuse a valid sign-in. The gateway may ask you to sign in again.

### Lightweight. Ready to go.

14–22 MiB for the Windows and macOS builds vs. 201–224 MiB for official aTrust client. Get onto your campus network with about a tenth of the download.

## Screenshots

<p align="center">
  <img src=".github/screenshots/overview.svg" width="764" alt="JustConnect on macOS with the main window at the upper left and Fudan connection settings at the lower right">
</p>

## Get started

### Install

| Platform | How to install |
| --- | --- |
| **Windows** · x64 or ARM64 | Run the installer, or extract the portable ZIP and open `JustConnect.exe`. |
| **macOS** · 14.4 or later, Apple silicon or Intel | Open the DMG and drag JustConnect into Applications. |
| **Linux** · x64 | Extract the portable archive and run `bin/JustConnect`, or use `sudo apt install ./JustConnect-…-linux-x64.deb` on a compatible system. |

Windows installers are unsigned, so Windows may show a warning. If you authorize **Automatic routing**, Windows installs a shared helper under Program Files. Uninstalling the app for one user leaves that helper and the `JustConnectNetworkRecovery` service in place so other users and pending network recovery can still use them.

macOS builds are not notarized. If macOS blocks the first launch, confirm you downloaded the DMG from [JustConnect Releases](https://github.com/wtalioy/JustConnect/releases), then go to **System Settings → Privacy & Security → Open Anyway**.

#### Linux requirements

- **Sign-in** requires WebKitGTK 4.1. The `.deb` installs it as a dependency. For the portable build, install it through your distribution’s package manager. On native Wayland, the sign-in page opens in a separate window. Choose **Show sign-in window** to bring it back. Closing it cancels sign-in. For an embedded page, use X11 or run JustConnect with `QT_QPA_PLATFORM=xcb` on XWayland.
- **Automatic routing** requires polkit and an active systemd-resolved with `/etc/resolv.conf` using its DNS stub at `127.0.0.53`. The `.deb` installs the network helper. With the portable build, run `sudo ./setup-network-helper.sh` from the extracted directory after installing or upgrading.
- **Saved sign-in** requires a Secret Service keyring. Without one, JustConnect keeps the sign-in in memory until you quit.
- **Simplified Chinese** uses your system fonts. If you see boxes instead of Chinese characters, install a Chinese font such as WenQuanYi Micro Hei and reopen JustConnect.

The `.deb` is built and tested on Debian 13. See [Building on Linux](docs/build-linux.md) for source builds and packaging details.

The portable helper is shared by all users of the portable build. To remove it, close JustConnect for all users and run `sudo ./setup-network-helper.sh --remove` from the same archive before deleting it. The script leaves the Debian package and network recovery records in place. If an older portable install replaced the Debian polkit action, reinstall the `.deb` to restore it.

### Update

Enable **Check for updates at startup** in **App settings** to check automatically for all connections. Choose **Check for updates → Install update** to download, verify, and install a new release. If you have a transfer or remote session in progress, choose **Later**. You can cancel the download with Esc. JustConnect disconnects after verifying the download, then installs the update and reopens. It only tries to reconnect if the saved connection was active and **Connect at startup** was enabled. The Windows installer, a writable macOS app bundle, and the Linux `.deb` support in-app updates. Linux asks for system authorization when installing. On preview and portable builds, choose **Check for updates → Open release page** to download the stable package manually.

### Connect

To switch to Simplified Chinese, click the gear icon to open **App settings** and choose **Language → 简体中文**. You can change the language during an active connection.

Use the built-in Fudan University profile or add one for your aTrust gateway. For a custom gateway, enter its address and port, then click **Load** next to **Sign-in method** to see the options your server offers. Choose a routing mode under **Edit connection → Routing and security**.

For an existing Fudan connection, open **Preset domains** beside **Per-domain DNS** to add a missing rule. Checked domains keep their current DNS settings. Review the draft and click **Save** to apply it.

For a second account, choose **Add connection → Use current server and sign-in method**. Check certificate and routing settings before connecting. Each connection keeps its own account and saved sign-in. Clearing the current account cache keeps the account linked.

To share a gateway, choose **Export saved → School template**. The template contains the server address, port, and sign-in type. Load the server's methods again after importing. **Personal settings** may include your username, phone number, and private routing rules. Both options use the last saved settings and exclude passwords, authenticator keys, and sign-in sessions.

#### Automatic routing

Click **Connect** and follow the sign-in and network permission prompts. This default mode routes authorized campus IPv4 traffic over TCP and UDP. Other traffic stays on your existing network. Try the actual website or app to check access. The campus tunnel does not carry ICMP, so `ping` cannot verify it.

JustConnect chooses temporary loopback ports for browser integration. To use fixed proxy ports, select **Local proxy only**.

#### Local proxy only

Select **Local proxy only**, click **Connect** and sign in. Once the proxy is ready, open **Details → Overview → Copy** and choose **SOCKS5 URL** or, if enabled, **HTTP URL**. For apps with separate fields, use `127.0.0.1` and the port shown for that protocol. Your app handles routing. JustConnect leaves system routes, DNS and proxy settings alone and needs no privileged network helper.

Send campus hostnames through the proxy so JustConnect can resolve them with campus DNS. If Firefox connects directly to JustConnect over SOCKS5, enable **Proxy DNS when using SOCKS v5**.

**Using Clash Verge Rev?** Once connected, choose **Import into Clash Verge Rev** from the connection menu. Review the rule count before confirming. This updates all profiles. Your global script runs first, then JustConnect places its rules ahead of your existing rules. The first import keeps the original file as `Script.js.justconnect.bak`.

To undo the import, choose **Remove JustConnect rules** from the connection menu, even after disconnecting. This keeps edits to your own script. If the generated section has changed, JustConnect stops without overwriting it. After either action, use **Reactivate Profiles** in Clash Verge Rev.

**Copying the script manually?** Choose **Copy Clash script**, then open the extend script in your proxy app. For example, use [Extend Script](https://www.clashverge.dev/guide/script.html) in Clash Verge Rev.

- **New script:** Paste the whole script.
- **Existing script:** Paste the `addJustConnect` function and call `addJustConnect(config);` before your `main` returns.

Apply the script in **Rule** mode. It adds a node named after your connection and uses the gateway’s campus rules, including protocol and port limits, while keeping your existing rules. If an authorized SSH destination is missing, add its IPv4 address and port under **Additional Clash destinations** (for example, `192.0.2.10:22`), then reconnect and import or copy the updated script.

After copying or importing, open **Details** to check your configured destinations. A rule may already be covered, or the gateway may not grant access to the requested address and port. If campus DNS has no answer yet, retry the export without reconnecting. The diagnostic summary omits this destination list.

#### Check an access path

While connected in either mode, open **Details → Access path**. Enter a hostname or IP address, choose the protocol and port, then select **Check rules**. JustConnect compares the current gateway grants, network protection and available DNS records. It sends no traffic to the destination and makes no DNS query. A matching rule alone cannot confirm that a service is available. The address stays out of copied diagnostics and clears when you close the dialog or disconnect.

To [report a connection problem](https://github.com/wtalioy/JustConnect/issues/new?template=connection.md), open **Details → Overview** and choose **Copy diagnostics** or **Copy → Diagnostic summary**. Review the summary before posting. Keep raw logs, account details and sign-in links private.

If disconnecting stalls, copy the diagnostic summary while the app is waiting. For local troubleshooting, **Details → Logs → Open log file** opens `justconnect.log`. On restart or when the log reaches 1 MiB, JustConnect keeps the last segment as `justconnect.log.previous` in the same folder. After a forced quit, check that file before restarting again. Match the `connection` value across entries to see which step was still pending.

## License and credits

JustConnect’s own code is licensed under the [GNU General Public License v3.0](LICENSE).

See [Third-Party Notices](ThirdPartyNotices.txt) for upstream credits and license terms.
