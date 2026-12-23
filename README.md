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
- **Clash coexistence.** Leave Clash running when you connect. Flip the system proxy or TUN switch freely as you prefer. Quit and reopen it whenever you like. Your campus connection stays up.
- **Stay direct on Tailscale.** Avoid forcing an existing direct tailscale connection through a relay.

### Sign in once. Reconnect in a click.

Always remember your saved sign-in between launches. As long as it’s still valid, just click Connect.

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

The `.deb` is built and tested on Debian 13. See [Building on Linux](docs/build-linux.md) for source builds and packaging details.

The portable helper is shared by all users of the portable build. To remove it, close JustConnect for all users and run `sudo ./setup-network-helper.sh --remove` from the same archive before deleting it. The script leaves the Debian package and network recovery records in place. If an older portable install replaced the Debian polkit action, reinstall the `.deb` to restore it.

### Update

JustConnect checks GitHub for the latest stable release at startup by default. To turn this off for all connections, clear **App settings → Startup → Check for updates at startup**.

Choose **Check for updates → Install update** to download, verify, and install a new release. If you have a transfer or remote session in progress, choose **Later**. You can cancel the download with Esc. JustConnect disconnects after verifying the download, then installs the update and reopens. It only tries to reconnect if the saved connection was active and **Connect at startup** was enabled. The Windows installer, a writable macOS app bundle, and the Linux `.deb` support in-app updates. Linux asks for system authorization when installing. On preview and portable builds, choose **Check for updates → Open release page** to download the stable package manually.

### Connect

To switch to Simplified Chinese, click the gear icon to open **App settings** and choose **Language → 简体中文**. You can change the language during an active connection.

Use the built-in Fudan University connection or add your own. Click the connection name in the upper-left corner of the home screen (for example, **Fudan**) to open the connection menu. Disconnect before adding or editing a connection.

- **Change routing or DNS.** Choose **Edit current connection…** and scroll to **Routing and security**. For Fudan, open **Presets** beside **Per-domain DNS** to add missing rules. Checked domains keep their current settings. Click **Save** to apply your changes.
- **Use another gateway.** Choose **Add connection…**, enter a name, and click **Continue**. Enter the server address and port, then click **Load** next to **Sign-in method** to see the available options.
- **Add a second account.** Choose **Add connection…** and check **Use current server and sign-in method** before clicking **Continue**. Review the certificate and routing settings. Each connection keeps its own account and saved sign-in. Clearing the current account cache keeps the account linked.

Setting up a connection with classmates? [Share or import a school template](#share-or-back-up-a-connection).

#### Automatic routing

Click **Connect** and follow the sign-in and network permission prompts. This default mode routes authorized campus IPv4 traffic over TCP and UDP. Other traffic stays on your existing network. Try the actual website or app to check access. The campus tunnel does not carry ICMP, so `ping` cannot verify it.

JustConnect chooses temporary loopback ports for browser integration. To use fixed proxy ports, select **Local proxy only**.

#### Local proxy only

Select **Local proxy only**, click **Connect** and sign in. Once the proxy is ready, **Details → Overview → Local entry** shows the SOCKS5 address and the HTTP address if enabled. Use the host and port shown for your protocol. Your app handles routing. JustConnect leaves system routes, DNS and proxy settings alone and needs no privileged network helper.

Send campus hostnames through the proxy so JustConnect can resolve them with campus DNS. If Firefox connects directly to JustConnect over SOCKS5, enable **Proxy DNS when using SOCKS v5**.

**Using Clash Verge Rev?** Once connected, choose **Import into Clash Verge Rev** from the connection menu. Review the rule count before confirming. This updates all profiles. Your global script runs first, then JustConnect places its rules ahead of your existing rules. The first import keeps the original file as `Script.js.justconnect.bak`.

To undo the import, choose **Remove JustConnect rules** from the connection menu, even after disconnecting. This keeps edits to your own script. If the generated section has changed, JustConnect stops without overwriting it. After either action, use **Reactivate Profiles** in Clash Verge Rev.

**Copying the script manually?** Choose **Copy Clash script**, then open the extend script in your proxy app. For example, use [Extend Script](https://www.clashverge.dev/guide/script.html) in Clash Verge Rev.

- **New script:** Paste the whole script.
- **Existing script:** Paste the `addJustConnect` function and call `addJustConnect(config);` before your `main` returns.

Apply the script in **Rule** mode. It adds a node named after your connection and uses the gateway’s campus rules, including protocol and port limits, while keeping your existing rules. If an authorized SSH destination is missing, add its IPv4 address and port under **Additional Clash destinations** (for example, `192.0.2.10:22`), then reconnect and import or copy the updated script.

After copying or importing, open **Details** to check your configured destinations. A rule may already be covered, or the gateway may not grant access to the requested address and port. If campus DNS has no answer yet, retry the export without reconnecting. The copied log omits this destination list.

### Share or back up a connection

On the home screen, click the connection name in the upper-left corner and choose **Edit current connection…**. At the bottom of the editor, click **Export saved** between **Import** and **Reset**.

- **School template** shares only the server address, port, and sign-in type.
- **Personal settings** is for your own backup. It may include your username, phone number, and private routing rules. In JustConnect 0.1.0, **Export** creates this kind of file. Keep it private.

Both options use the last saved settings and exclude passwords, authenticator keys, and sign-in sessions.

**Export saved unavailable?** Disconnect first. For a new connection, click **Save**, then reopen it with **Edit current connection…**.

**To import a school template** from a classmate, open the connection menu while disconnected.

1. Choose **Add connection…**, enter a name, and click **Continue**.
2. Click **Import**, select the `.ini` file, review the changes, and choose **Import into draft**.
3. Click **Load** next to **Sign-in method**, select your method, and click **Save**.

## Troubleshooting

### Check an access path

While connected in either mode, open **Details → Access path**. Enter a hostname or IP address, choose the protocol and port, then select **Check**. JustConnect compares the current gateway grants, network protection and available DNS records. It sends no traffic to the destination and makes no DNS query. A matching rule alone cannot confirm that a service is available. The address stays out of the copied log and clears when you close the dialog or disconnect.

### Report a problem

When the problem occurs, choose **Details → Logs → Copy** and paste the result into a [connection issue](https://github.com/wtalioy/JustConnect/issues/new?template=connection.md). Include what you did and when it failed. If disconnecting stalls, copy the log while the app is still waiting.

If you had to force quit, restart once and choose **Details → Logs → Open file**. In the same folder, look for `justconnect.log.previous` and include the entries around the failure.

## License and credits

JustConnect’s own code is licensed under the [GNU General Public License v3.0](LICENSE).

See [Third-Party Notices](ThirdPartyNotices.txt) for upstream credits and license terms.
