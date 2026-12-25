<!--
Copyright (c) 2026 Manuel Herrador Muñoz. All rights reserved.
Licensed under the Business Source License 1.1 (BSL-1.1).
See LICENSE file in the repository root for full terms.
-->

# PostQNet demo: three steps

You need your VPS (Ubuntu 24.04 or Debian 13, x86-64), a free Cloudflare account, and a Windows 10 or 11 PC with Chrome or Edge 152 or newer.

## 1. Set up the server

Open the `server` folder and double-click **`deploy.bat`**. It asks for the address and login of your VPS, installs the server there, and saves the server's public key file in `website\.well-known\pqn.json`. Then it tests the tunnel from your PC.

If the test says that UDP is blocked, allow **UDP port 443** in the web panel of your VPS provider and run `deploy.bat` again. PostQPN on the same VPS is not affected: it uses UDP 51900 and 3478.

## 2. Put the website on Cloudflare Pages

1. Log in at <https://dash.cloudflare.com> and open **Workers & Pages**. Choose **Create application**, then **Get started** for Pages, then **Drag and drop your files**.
2. Type **`postqnet`** as the project name and drop the whole `website` folder on the page.
3. Choose **Deploy site**.

Your page is now at <https://postqnet.pages.dev>. To upload it again later, open the project and choose **Create a new deployment**.

**If the name is taken,** Cloudflare adds a few characters to it. Then run `deploy.bat` again, type the new name when it asks for the website, and upload the folder once more. The extension knows only the name above, so on your page, click the PostQNet button in the toolbar once and choose **Open pqn:// links on this site**.

**If the page says that the upload left out the key file's folder,** upload with Cloudflare's own program instead. Install [Node.js](https://nodejs.org), open a terminal in this folder and run `npx wrangler pages deploy website --project-name postqnet`.

## 3. Install PostQNet on your PC

Open the `windows` folder and double-click **`install.cmd`**. It ends with one step in the browser: open `chrome://extensions`, switch on **Developer mode**, choose **Load unpacked** and pick the folder it shows you.

Now open <https://postqnet.pages.dev> and click the blue sign.

## Good to know

- **The key file is public and contains the IP address of your VPS.** Browsers need it to find the server.
- **Keep a private copy of `/etc/postqnet/identity.json`** from the VPS. If you lose it, every visitor has to accept a new identity.
- To update the server or the site behind it, run `deploy.bat` again. The keys stay the same.
- **To keep the site to yourself,** log in on the VPS and run `pqn-edge clients --dir /etc/postqnet --private yes`. Then run `deploy.bat` again and upload the website once more. From then on, the page that asks before opening shows each visitor their own key. Add yours with `pqn-edge clients --dir /etc/postqnet --add KEY` and `systemctl restart pqn-edge`.
- To remove everything: `deploy.bat -Uninstall` on the server side, `uninstall.cmd` on the PC.
- The Windows programs are not signed yet, so Windows may warn you the first time.
