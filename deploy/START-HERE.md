<!--
Copyright (c) 2026 Manuel Herrador Muñoz. All rights reserved.
Licensed under the Business Source License 1.1 (BSL-1.1).
See LICENSE file in the repository root for full terms.
-->

# PostQNet demo: three steps

> ## Check the machine first
>
> **All three steps start on your Windows PC. There is nothing to type on the VPS.**
>
> `deploy.bat` is a Windows file, although it sets up the VPS: double-click it on your PC, and it logs in to the VPS by itself. Do not copy it to the VPS, do not look for a `.sh` version of it, and do not start `vps-setup.sh` by hand.

You need:

- a VPS with Ubuntu 24.04 or Debian 13 (x86-64), its IP address and its password
- a free Cloudflare account
- a PC with Windows 10 or 11, and Chrome or Edge 152 or newer

## 0. WINDOWS PC: unpack the download

1. Right-click `PostQNet.zip` and choose **Properties**. If there is a box **Unblock** at the bottom, tick it and choose **OK**. That saves you a warning for every file later.
2. Right-click the zip again and choose **Extract All**. From now on, work in the unpacked folder `PostQNet`, not in the zip.

If Windows still says "Windows protected your PC" when you start one of these files, choose **More info**, then **Run anyway**. The programs are not signed yet.

## 1. WINDOWS PC: set up the server

Open the folder `server` and double-click **`deploy.bat`**. A window opens and asks:

| It asks for | You type |
|---|---|
| Your VPS address | the IP address of your VPS, for example `203.0.113.10`, then Enter |
| Login user on the VPS [root] | just Enter, or the user name that your provider gave you |
| Address of the website on Cloudflare Pages [postqnet.pages.dev] | just Enter |
| the password | the password of the VPS, then Enter. **Nothing appears while you type.** It asks only the first time |

It installs the server on the VPS, saves the server's public key file in your folder `website`, and tests the tunnel from your PC.

**Good if it ends with `OK: The server is ready.`** Press Enter to close the window.

If the test ends with `PQN-E104`, something blocks UDP: allow **UDP port 443** in the web panel of your VPS provider and run `deploy.bat` again. PostQPN on the same VPS is not affected: it uses UDP 51900 and 3478.

## 2. BROWSER: put the website on Cloudflare Pages

Do this after step 1, because step 1 puts the key file into the folder `website`.

1. Log in at <https://dash.cloudflare.com> and open **Workers & Pages**.
2. Choose **Create application**, then **Get started** in the part about **Pages**, then **Drag and drop your files**.
3. Type **`postqnet`** as the project name. **Look at the address that Cloudflare shows: it has to end in `.pages.dev`.** If it ends in `.workers.dev`, you are in the form for Workers. Go back and choose Pages.
4. Drag the whole folder `website` onto the page (the folder itself, from the unpacked `PostQNet` folder).
5. Choose **Deploy site**.

Then check these two addresses:

| Open | Good if |
|---|---|
| <https://postqnet.pages.dev> | you see the PostQNet page |
| <https://postqnet.pages.dev/.well-known/pqn.json> | you see text that starts with `{` and contains the IP address of your VPS |

To upload the folder again later, open the project and choose **Create a new deployment**.

**If the name is taken,** Cloudflare adds a few characters to it. Then run `deploy.bat` again, type the new name when it asks for the website, and upload the folder once more. The extension knows only the name above, so on your page, click the PostQNet button in the toolbar once and choose **Open pqn:// links on this site**.

**If the page says that the upload left out the key file's folder,** upload with Cloudflare's own program instead. Install [Node.js](https://nodejs.org) on the PC, open a terminal in the unpacked folder and run `npx wrangler pages deploy website --project-name postqnet`.

## 3. WINDOWS PC: install PostQNet

1. Open the folder `windows` and double-click **`install.cmd`**. **Good if it says `OK: Chrome and Edge know where to find it`.** It has also copied the path of a folder, which you need in a moment.
2. In the browser, open `chrome://extensions` (in Edge `edge://extensions`), switch on **Developer mode** and choose **Load unpacked**. In the window that opens, click into the field **Folder** at the bottom, paste the path (Ctrl+V) and choose **Select Folder**.
3. Open <https://postqnet.pages.dev>, or reload it if it is open. **Good if it says "PostQNet is installed. Click the sign."**
4. Click the blue sign, then **Open for 15 minutes**. The demo page opens, and the PostQNet button in the toolbar shows **PQ**.

`TESTING.md` goes on from here: five things to check by hand (part 5) and the interception drill (part 6).

## Good to know

- **The key file is public and contains the IP address of your VPS.** Browsers need it to find the server.
- **Keep a private copy of `/etc/postqnet/identity.json`** from the VPS. If you lose it, every visitor has to accept a new identity.
- To update the server or the site behind it, run `deploy.bat` again. The keys stay the same. Then upload the folder `website` again, so that visitors download this version, run `install.cmd` again and click the reload arrow of PostQNet in `chrome://extensions`.
- **To keep the site to yourself,** log in on the VPS (`ssh root@` and its address) and run `pqn-edge clients --dir /etc/postqnet --private yes`. Then, on your PC, run `deploy.bat` again and upload the website once more. From then on, the page that asks before opening shows each visitor their own key. Add yours on the VPS with `pqn-edge clients --dir /etc/postqnet --add KEY` and `systemctl restart pqn-edge`.
- To remove everything: `deploy.bat -Uninstall` for the server (also on your PC), `uninstall.cmd` for the PC.
