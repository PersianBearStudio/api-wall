# API Wall

**A safe place on your own computer for your API keys.**

---

## Table of contents

0. [What it looks like](#what-it-looks-like)
1. [What is API Wall?](#1-what-is-api-wall)
2. [What problem does it solve?](#2-what-problem-does-it-solve)
3. [Why should I use it?](#3-why-should-i-use-it)
4. [How it protects your keys](#4-how-it-protects-your-keys)
5. [Features](#5-features)
6. [Which computers and phones it works on](#6-which-computers-and-phones-it-works-on)
7. [Installing on Linux](#7-installing-on-linux)
8. [Installing on Windows](#8-installing-on-windows)
9. [Installing on Android](#9-installing-on-android)
10. [Your first five minutes: a step-by-step tutorial](#10-your-first-five-minutes-a-step-by-step-tutorial)
11. [How to keep your vault safe (backups)](#11-how-to-keep-your-vault-safe-backups)
12. [Security and privacy in plain language](#12-security-and-privacy-in-plain-language)
13. [Troubleshooting](#13-troubleshooting)
14. [Frequently asked questions](#14-frequently-asked-questions)
15. [For developers](#15-for-developers)

![The credential list with a selected key](docs/screenshots/02-credentials.png)

---

## What it looks like

| Creating a vault | A key and its details |
|---|---|
| ![Create a vault](docs/screenshots/01-create-vault.png) | ![Credential details](docs/screenshots/02-credentials.png) |

| Revealing a key (after re-entering your password) | Persian, right to left |
|---|---|
| ![Reveal](docs/screenshots/04-reveal.png) | ![Persian interface](docs/screenshots/03-persian-rtl.png) |

---

## 1. What is API Wall?

An **API key** (also called an API token, access token, or secret key) is a long password that lets
a program talk to a service on your behalf. For example, an OpenAI key lets a program use OpenAI,
and a GitHub token lets a program work with your GitHub account.

**API Wall is a program that stores those keys safely on your own device.** It is like a
fireproof safe for your API keys, plus a notebook that remembers which key belongs to what, when
it expires, and whether it still works.

It is **not** a website, it is **not** an account you sign up for, and it does **not** send your
keys anywhere. It is an ordinary application that runs on your computer or phone.

## 2. What problem does it solve?

Most people keep API keys in one of these places:

- a text file called `.env`, sitting on the desktop
- a note app, a spreadsheet, or a chat message to themselves
- the browser, copy-pasted into a website builder
- their memory

All of these have the same two problems:

1. **They are not protected.** Anyone who can open the file can read the key. If the file ends up
   in a backup, a screenshot, or a shared folder, the key leaks.
2. **Nobody remembers which keys exist.** Keys expire, get rotated, or get revoked, and the only
   way to find out is to try them and watch something fail.

API Wall fixes both. Your keys are stored in one encrypted file, and the application keeps track
of what each key is for, when it expires, and whether the service still accepts it.

## 3. Why should I use it?

- **Nothing to sign up for.** No account, no email address, no cloud service.
- **Your keys stay yours.** The encrypted file lives on your device. Nobody else can read it.
- **You can see what you have.** One screen lists every key, grouped how you like.
- **You find out before things break.** Expiry dates are visible, and you can ask the service
  "does this key still work?" with one click.
- **You can move it.** One encrypted backup file carries everything to a new computer or phone.
- **It works in English and Persian**, with proper right-to-left layout.

## 4. How it protects your keys

Three things happen, in order, when you save a key.

**Step 1 — Your master password becomes a key.**
You choose one master password. API Wall turns it into a strong encryption key using a method
called Argon2id. That method is deliberately slow and memory-hungry, which is exactly what you
want: it means someone who steals your vault file cannot try millions of passwords per second.

**Step 2 — That key unlocks a filing cabinet.**
The key from step 1 does not encrypt your keys directly. Instead it unlocks a small set of
"workspace keys". Each workspace you create is a separate locked drawer, so a key from one
workspace can never open another.

**Step 3 — Every single value is sealed on its own.**
Each key you store, and each label and note you write, is sealed individually with AES-256-GCM.
Every seal uses its own fresh key derived from the workspace key, plus a fresh random number. This
means two copies of the same key never look the same in the file, and an attacker cannot
rearrange the encrypted pieces to make a valid one.

The practical result: **your vault file is useless without your master password.** Someone can
copy it onto a USB stick and still not read a single key out of it.

There is one deliberate exception worth knowing. **Status and expiry dates are stored unencrypted**
so the list stays fast to filter. That means someone who has your vault file (but not your
password) can tell that you have, say, three credentials and that one expired last week. They
cannot see any name, note, tag, provider, or key. This trade-off is documented rather than hidden.

## 5. Features

### Managing keys

| Feature | What it does |
|---|---|
| **Vault** | One encrypted file that holds everything. You create it once with a master password. |
| **Workspaces** | Folders for your keys, for example "Work", "Personal", "Testing". Each one is a separate locked drawer with its own encryption key. |
| **Credentials** | One entry per key. It has a label, an optional description, an environment (like "prod"), tags, and an expiry date. |
| **Multiple fields** | A credential can hold more than one secret, for example an API key plus a client secret. |
| **Search** | Search by label, provider, or tag. The search works without decrypting the database, and it cannot be used to guess what is inside. |
| **Duplicate detection** | If you save a key you already have, API Wall notices and tells you. It can do this without decrypting anything. |
| **Editing and deleting** | Edit any field. Deleting moves a credential out of the list; "delete permanently" removes it and every stored earlier version. |

### Using keys

| Feature | What it does |
|---|---|
| **Copy** | Puts the key on the clipboard. The clipboard is cleared automatically after about 30 seconds, and only if nothing else has replaced it in the meantime. |
| **Reveal** | Shows the key on screen for a short time (desktop only — Android has no reveal). It always asks you to type your master password again first. You can turn reveal off entirely in Settings. |
| **Provider checks** | Ask a service whether a key still works. The answer is reported as one of: valid, expiring soon, expired, invalid, limited permissions, rate limited, unreachable, or provider error. |
| **Check history** | Every check is recorded, so you can see when a key last worked. |
| **Background validation** | An optional switch in Settings that re-checks your keys on a schedule while the vault is unlocked and the app is open. Off by default; each key can be excluded; skipped in offline mode. |
| **Expiry tracking** | Set an expiry date and API Wall warns you before it passes. |
| **Offline mode** | A switch that stops the application from making any network request at all. |

### Providers

API Wall knows how to check keys from **OpenAI**, **DeepSeek**, **NVIDIA NIM**, **GitHub**, and
**Cloudflare**, and it can be told about any other service that speaks the same language as OpenAI.

Each provider is honest about what it can and cannot tell us. For example, DeepSeek publishes your
account balance but no usage history; GitHub publishes rate limits but only tells you about billing
if your token has the right permissions. API Wall shows you which is which instead of pretending.

### Safety and records

| Feature | What it does |
|---|---|
| **Encrypted backup** | Writes one encrypted file containing everything, protected by its own passphrase. |
| **Restore** | Rebuilds a vault from a backup, with a new master password. You do not need the old one. |
| **Import** | Reads keys from a `.env` file, a `.csv`, or a `.json` file. It shows a masked preview first, so nothing is written until you say so. |
| **Activity log** | Records what happened and when: unlocks, copies, reveals, edits, rotations, exports. |
| **Integrity check** | The activity log is protected by a chain of authentication codes. If anything in it is altered, the check says so. |

### Look and feel

- **English and Persian**, with proper right-to-left layout (not just translated words — the whole
  interface mirrors).
- **Dark and light** appearance. Dark mode styles every control, including dropdowns and date
  fields, so no light native widgets appear on dark surfaces.
- **Settings** keeps its **Save** button pinned at the top while you scroll.
- **Password fields** have an eye button to show or hide what you typed.
- **Keyboard friendly**: everything can be reached without a mouse, and controls are labelled for
  screen readers.
- **Runs on Linux, Windows and Android** from the same source.

## 6. Which computers and phones it works on

| Platform | What you download | Status |
|---|---|---|
| **Linux** (x86-64) | `.AppImage` or `.deb` | See the verification table at the end of this file |
| **Windows** (10 and 11, 64-bit) | `-setup.exe` installer | See the verification table at the end of this file |
| **Android** (8.0 and newer) | `.apk` | See the verification table at the end of this file |

Every release page includes a table showing exactly what was built, what was tested, and on which
system. That table is the authoritative answer, and it is updated with each release.

## 7. Installing on Linux

There are two formats. Pick one — you do not need both.

### Option A: the `.deb` package (Ubuntu, Debian, Linux Mint, Pop!_OS, Zorin)

1. Download `api-wall-<version>-linux-amd64.deb` from the
   [Releases page](https://github.com/PersianBearStudio/api-wall/releases).
2. Open a terminal in the folder where you downloaded it, and run:

```bash
sudo apt install ./api-wall-0.3.1-linux-amd64.deb
```

Replace `0.3.1` with the version you downloaded. The `./` at the start matters: it tells `apt` to
install the file in this folder rather than searching the internet for a package with that name.

3. Start it from your applications menu (**API Wall**), or from a terminal:

```bash
apiwall-desktop
```

### Option B: the `.AppImage` (any Linux distribution)

The AppImage is a single file that runs on almost any Linux distribution. It needs no installer
and no administrator password.

1. Download `api-wall-<version>-linux-x86_64.AppImage`.
2. Make it executable. In a terminal, in the folder you downloaded it to:

```bash
chmod +x api-wall-0.3.1-linux-x86_64.AppImage
```

3. Run it:

```bash
./api-wall-0.3.1-linux-x86_64.AppImage
```

If you would like it in your applications menu, use a tool such as **AppImageLauncher**, or create
a shortcut with your desktop environment.

### If the AppImage will not start

Some distributions no longer include FUSE, which AppImages need. Either install it:

```bash
# Ubuntu or Debian
sudo apt install libfuse2
```

or run the AppImage without FUSE:

```bash
./api-wall-0.3.1-linux-x86_64.AppImage --appimage-extract-and-run
```

### Before the interface appears

The application needs the system's web engine, which is normally already installed. If the window
opens blank or the program exits immediately, install it:

```bash
sudo apt install libwebkit2gtk-4.1-0
```

### Updating on Linux

Download the new file and install it the same way. Your vault is not touched by an update — it
lives in `~/Documents/apiwall.vault.db` and the installer never modifies it.

## 8. Installing on Windows

### What to download

Download `api-wall-<version>-windows-x64-setup.exe` from the
[Releases page](https://github.com/PersianBearStudio/api-wall/releases).

### Installing

1. Double-click the file you downloaded.
2. Windows will show a blue "Windows protected your PC" screen, because the installer is not
   signed with a paid commercial certificate. This is expected for free and open-source
   software. Click **More info**, then **Run anyway**.
3. Follow the installer. It installs for the current user, so it does not need administrator
   rights.
4. Start API Wall from the Start menu.

There is no separate portable build in this release; the installer is the only Windows package.


### Where your data is stored on Windows

- The vault file: `%USERPROFILE%\Documents\apiwall.vault.db`
- Application settings: `%APPDATA%\dev.apiwall.desktop\`

### Updating on Windows

Run the installer for the new version. It replaces the application and leaves your vault alone.

### About the clipboard on Windows

When you copy a key, API Wall clears the clipboard after about 30 seconds. On Windows, the
operating system also keeps a clipboard history and, if you have signed in with a Microsoft
account, may sync the clipboard to your other devices. API Wall writes copied keys through the
clipboard's secret mode, which sets the Windows clipboard-exclusion formats so the key is kept out
of clipboard history and cloud sync; on Linux and macOS it sets the clipboard-manager history
hint, and on Android the clip is marked sensitive. This has not been manually verified on a
Windows desktop in this environment. Any program that can read the clipboard can still read a key
while it is on the clipboard, so use **Reveal** if you would rather not put it there at all.

## 9. Installing on Android

### What to download

Download `api-wall-<version>-android.apk` from the
[Releases page](https://github.com/PersianBearStudio/api-wall/releases).

### Installing

1. Open the downloaded `.apk` file. Your phone will ask whether to allow this app to install
   unknown applications. This happens because the app did not come from the Play Store.
2. The exact wording depends on your Android version:
   - **Android 8 and 9:** Settings shows an "Install unknown apps" switch. Turn it on for your
     browser or file manager, then go back and open the file again.
   - **Android 10 and newer:** you will see a prompt with a **Settings** button. Tap it, enable
     **Allow from this source**, then press the back button and tap **Install**.
3. If Play Protect says the app is unsafe, choose **Install anyway**. Play Protect says this about
   any application it has not seen before.
4. Open **API Wall** from your app drawer.

### Minimum version

Android **8.0 (Oreo)** or newer.

### Permissions

API Wall requests **one** Android permission: **internet access**. It asks for no storage
permission, no camera, no location, and no access to your contacts or files. Its vault is written
into the app's own private folder, which every app may use without asking.

Internet access is requested for provider checks: the **Validate** button asks a provider whether
a key is still accepted, and the optional **Background validation** switch in Settings repeats
that check on a schedule. Background validation is off by default, and nothing is sent anywhere
unless you press **Validate** or turn that switch on. There is a global **Offline mode** switch in
Settings that stops every network request even then.

The permission list of every released APK is printed during the build and recorded on the release
page, so you can check this claim for yourself instead of taking our word for it.

### Where your data is stored on Android

In the application's private storage: `/data/data/dev.apiwall.desktop/files/apiwall.vault.db`.
No other application and no file manager can read this folder. Your vault travels with the app
when you use Android's backup features only if you enable them yourself.

### Updating on Android

Download the new APK and install it over the old one. Because every build is signed with the same
development key, Android accepts the update and keeps your vault. If Android refuses with
"App not installed", uninstall the old version first — your vault file will be removed with it, so
make a backup first.

## 10. Your first five minutes: a step-by-step tutorial

### Step 1 — Create your vault

When API Wall opens for the first time you will see a small window asking for a **vault file**
location.

On Windows and Linux you can leave the suggested location as it is, or click **Browse…** to pick
the folder and file name in a file dialog. On Android the location is chosen for you.

Click **Create vault**. A second window appears and asks you to choose a **master password** and
type it twice.

> **Choose a passphrase, not a password.** Four or five unrelated words, like
> `harbour-saffron-lantern-quiet`, are both easier to remember and much harder to guess than
> `P@ssw0rd!`. There is no way to recover this password. If you lose it, the vault cannot be
> opened by anyone, including us. Write it down and put the paper somewhere physically safe.

The strength bar tells you how you are doing. When you are happy, click **Continue**.

### Step 2 — Create your first credential

You are now looking at the main window. On the left is a list of workspaces; the middle is your
list of keys; the right is a details panel.

1. Click **+ Add credential**.
2. Give it a **label**. This is the name you will recognise it by, for example `OpenAI production`.
3. Choose the **provider**, or leave it on **Detect automatically** and paste the key first: API Wall inspects the key prefix locally and picks the service when it recognises it. You can also choose **Enter manually…** to type any name, or **No provider** to leave it blank. The provider is never required.
4. Choose which **workspace** it belongs in.
5. Paste your key into the value box. The box hides what you type; use the eye button to show or hide it while typing.
   - When you paste, API Wall removes stray spaces and line breaks at the ends, which is almost
     always what you want. The key itself is stored exactly as you pasted it otherwise.
6. Optionally add a description, an environment like `prod`, some tags, and an expiry date.
7. Click **Save**.

The credential appears in the list with a grey dot, meaning "not checked yet".

### Step 3 — Organise your keys

- **Workspaces** are the big folders. Click **+ New workspace** in the left sidebar to add one, for
  example "Client work".
- **Tags** are the small labels. Put `prod`, `staging`, or a client name in the tags box, separated
  by commas. Tags are searchable.
- **Search** with the box at the top of the sidebar. Typing `prod` shows everything tagged or named
  with that word.

### Step 4 — Copy a key for use somewhere else

1. Click the credential in the list.
2. Click **Copy** in the details panel.
3. A message appears: *"Copied. The clipboard clears automatically."* Paste it into whatever needs
   it.
4. Leave it alone. After about thirty seconds API Wall wipes the clipboard, as long as nothing else
   has replaced its contents in the meantime.

### Step 5 — Look at a key on screen (optional)

If you need to *read* a key rather than paste it (desktop only — Android has no reveal because its single web view cannot isolate a revealed value; use **Copy** there instead):

1. Click **Reveal**.
2. Type your **master password** again. This is deliberate: it proves that a person is sitting
   there, not a program.
3. The key appears in a small, separate window for a short time. It disappears when the window
   loses focus, and it is drawn as a picture rather than as selectable text so that it cannot be
   searched or copied by accident.
4. For the next five minutes, revealing further keys does not ask again. You can change that
   window, or switch reveal off entirely, in **Settings**.

If you would rather reveal never be possible, open **Settings**, set **Allow reveal** to `off`,
and the button disappears from the interface.

### Step 6 — Find out whether a key still works

1. Click a credential.
2. Click **Validate**.

API Wall asks the provider whether the key is accepted. After a moment you get one of:

- **Valid** — the key works.
- **Expiring soon** or **Expired** — based on the date you set.
- **Invalid** — the provider rejected the key. It needs replacing.
- **Limited permissions** — the key works, but it cannot see what was asked for. GitHub and
  Cloudflare do this when a token is deliberately restricted.
- **Rate limited** — the provider asked us to slow down. Try again shortly.
- **Unreachable** — the provider could not be reached. Check your internet connection.
- **Provider error** — the provider answered with an error of its own.

The result is recorded, and **Check history** in the details panel shows the last few attempts.

If you want API Wall to re-check your keys automatically, turn on **Background validation** in
Settings and choose how often. It runs only while the vault is unlocked and the application is
open, never in offline mode. Each credential has an **Include in background checks** switch in
its details panel, so a key you would rather leave alone is skipped. Scheduled results are marked
as coming from the scheduler in the activity log.

### Step 7 — Edit or delete a credential

- **Edit**: select the credential, click **Edit credential**, change anything you like. To replace
  the secret itself, paste the new value; leave the box empty to keep the current one.
- **Delete**: select it and click **Delete permanently**. Confirm the prompt. This removes the
  credential and every earlier version of its secret.
- **Find a key you already have**: paste it into a new credential and save. API Wall detects the
  duplicate using a hidden fingerprint and records it in the activity log. It does not block you,
  because the same key can legitimately belong in two environments.

## 11. How to keep your vault safe (backups)

**Your vault is a single file.** If you delete it, you lose everything. If your disk dies, you lose
everything. So make backups.

In **Settings**, click **Backup**:

1. Choose where to save the backup file. Click **Choose…** to pick the location in a save dialog;
   the suggested name ends in `.apiwallbackup`.
2. Choose a **backup passphrase**. This is separate from your master password on purpose — it means
   you can restore the backup on a machine that has never seen your vault.
3. Click **Create encrypted backup**. A message tells you how many credentials were written and
   how large the file is.

The backup file ends in `.apiwallbackup`. It is encrypted with the backup passphrase. **Store the
passphrase somewhere different from the backup file**, or a thief who gets both has everything.

To restore, open API Wall on any machine and click **Restore from a backup** on the first screen.
You will be asked for the backup file (use **Browse…**), where the new vault should live (use
**Choose…**), the backup passphrase, and a new master password. Nothing carries over from the old installation — the restored vault is freshly encrypted
with brand-new keys, and the vault id changes.

The same **Import** button reads a `.env` file, a `.csv`, or a `.json` file — use **Browse…** to
pick it — and shows you a masked preview before anything is written.

> **If you import from a `.env` file, delete the original afterwards.** API Wall reads the file,
> but the original is still on your disk. Deleting it is not a perfect guarantee on an SSD, so the
> real advice is: stop keeping keys in `.env` files.

## 12. Security and privacy in plain language

### Where your data is stored

| What | Where |
|---|---|
| Your keys, labels, notes, tags | Inside the vault file, encrypted |
| The vault file (Windows, Linux) | `Documents/apiwall.vault.db` in your home folder |
| The vault file (Android) | The app's private folder, which no other app can read |
| Application settings | A small settings file in the app's configuration folder |
| Your master password | Nowhere. It is never written down anywhere, by us or by anyone else |

### Does anything leave my device?

**Not unless you ask it to.** The application makes no network request during normal use. It only
contacts a provider when you click **Validate**, or on the schedule you turn on with
**Background validation**, and it never contacts us, because there is no "us" to contact: there is
no server, no analytics, no crash reporting, and no telemetry of any kind.

The one honest caveat: when you validate a key, the provider learns your IP address and that a
request came from this application. That is unavoidable if you want to ask a provider a question.
There is a global **Offline mode** in Settings if you want to be certain nothing is ever sent.

### What happens if I forget my master password?

**Nothing can be done.** The vault cannot be opened, by us or by anyone. This is not a limitation
we chose for convenience — it is the direct consequence of not storing your password anywhere. A
system that can reset your password is a system that can be made to reset it by someone else.

If you think you might forget, make a backup now and keep the backup passphrase written down
somewhere physically safe.

### What API Wall does not protect you from

We would rather you knew these than believed something untrue:

- **A compromised computer or phone.** If malicious software is already running as you, it can read
  the vault while it is open. Nothing installed by a normal user can prevent that.
- **An administrator or root account.** Same reason.
- **Someone looking over your shoulder**, or a screen recorder, or a screenshot while a key is
  revealed.
- **Hibernation files and memory dumps.** When a machine hibernates, everything in memory — including
  keys for an unlocked vault — is written to disk.
- **Clipboard snooping on your own machine.** While a key is on the clipboard, any program running
  as you can read it. The thirty-second timer limits the window; it does not close it.
- **You being tricked.** If someone persuades you to reveal a key, no software can stop that.
- **A malicious provider.** To check a key, we have to send it to the service it belongs to. That
  service is trusted by definition, because it issued the key.
- **Android has no reveal.** Reveal is desktop-only, because Android's single web view cannot
  hold a revealed value in a separate trust domain. Use **Copy** on Android; the clip is marked
  sensitive to the operating system, though other apps can still read the clipboard while the
  key is on it. On Linux and Windows, reveal happens in a separate window with its own renderer.

### What we do claim

- Your vault file and your backups are useless to someone who has the file but not the password.
- Nobody can tell what your labels, notes, tags, providers, or keys are by looking at the file.
- Two copies of the same key look completely different inside the file.
- If anything in the vault or the activity log is altered by someone who has only the file, the
  integrity check detects it.
- Your provider credentials are never sent to any host other than the provider they belong to.

## 13. Troubleshooting

### The window opens but is completely blank

- **Linux:** install the web engine: `sudo apt install libwebkit2gtk-4.1-0`
- **Windows:** make sure WebView2 is installed. It ships with Windows 11 and with current Windows 10
  updates. If it is missing, Microsoft offers it as a free download ("Evergreen WebView2 Runtime").
- **Android:** force-stop the app and open it again. If it stays blank, your device's WebView may
  be out of date; update "Android System WebView" from the Play Store.

### "Vault is already open"

The application refuses to open the same vault file twice at once, to prevent two copies of the
same keys fighting over the file. API Wall shows which process is holding the vault. If it is
another API Wall process, the dialog offers **Close the other API Wall process**; after it closes,
API Wall opens the vault again and still asks for your master password. If the blocking program
is not API Wall, close it yourself and press **Try again**. If no process is running and a previous
run crashed, restart your computer, or delete the `.lock` file sitting next to the vault file.

### I cannot find my vault file

- **Windows and Linux:** look in your **Documents** folder for `apiwall.vault.db`. When you open a
  vault, the title bar path is shown on the lock screen.
- **Android:** it is in the app's private storage and cannot be browsed. Make a backup inside the
  application if you want a copy you can move.

### The installer is blocked by Windows SmartScreen

Click **More info**, then **Run anyway**. The message appears because the installer is not signed
with a commercial certificate. Code-signing certificates cost money and this is a free project.

### Android says "App not installed"

You are probably installing over an older build signed with a different key, or the file was
truncated during download. Re-download the APK and try again. If it still refuses, uninstall the
old version first — but remember that uninstalling deletes your vault, so make a backup inside the
app before you do.

### The AppImage refuses to run

Install FUSE (`sudo apt install libfuse2`) or use
`./api-wall-<version>-linux-x86_64.AppImage --appimage-extract-and-run`.

### Clicking the AppImage opens an "AppImageLauncher" window instead of API Wall

Some Linux systems install **AppImageLauncher**, which intercepts every AppImage so it can offer
to add it to your applications menu. It shows its own dialog and waits for you to answer before
starting the real application. This is not API Wall misbehaving. Either answer the dialog (once per
file), or remove AppImageLauncher, or run the AppImage's contents directly:

```bash
./api-wall-0.3.1-linux-x86_64.AppImage --appimage-extract
./squashfs-root/AppRun
```

### Validate says "Unreachable"

Your computer could not reach the provider. Check your internet connection, and check whether
**Offline mode** is switched on in Settings.

### Validate says "Limited permissions"

The key is fine but deliberately restricted. This is the normal and recommended state for GitHub
and Cloudflare tokens, which are usually scoped to specific repositories or zones. If you want
API Wall to see more, you must give the token more scope at the provider — which is a decision you
should make carefully.

### I forgot my master password

There is no recovery. See section 12. If you have a backup and remember the backup passphrase, you
can restore from it with a new master password.

### The clipboard is not clearing

It clears only if the clipboard still holds exactly what API Wall put there. If another application
copied something on top of it, API Wall leaves that alone on purpose. Copy the key again and leave
the clipboard untouched for thirty seconds.

## 14. Frequently asked questions

**Is it free?**
Yes. The full source code is in this repository under the GNU General Public License, version 3
or (at your option) any later version (SPDX: `GPL-3.0-or-later`). Version 0.1.0 was published
under the MIT licence; its GitHub release and tag have been withdrawn. Copies already obtained
remain MIT-licensed; see [Licence](#licence).

**Do I need an account?**
No. There is no account, no sign-up, and no email address.

**Does it phone home?**
No. There is no telemetry, no analytics, and no crash reporting. See section 12.

**Can I use it on more than one computer?**
Yes, with the same vault file. Copy the file to the second machine and open it with the same master
password. There is no automatic syncing, and that is deliberate — automatic syncing would mean
your vault travelling through somebody else's servers.

**Can I put the vault in Dropbox or Google Drive?**
You can, and many people do, because the file is encrypted. Understand the trade-off: you are
handing an encrypted blob to a cloud provider, and you will be unlocking the vault on two machines
at once if you are not careful. A backup file is usually the better answer.

**What if I want to check a key's status on Android?**
The Android build requests internet permission for provider checks, so **Validate** works there for
the built-in providers. Reveal is desktop-only; use **Copy** on Android.

**Does it work with services that are not in the list?**
You can safely store a key from *any* service — the provider field is optional, and you can type
any name or leave it blank. API Wall can also recognise many services offline from the key's
prefix or label; choosing one from the list or letting auto-detection fill it in adds its display
name. Automatic checking works for the five built-in providers (OpenAI, DeepSeek, NVIDIA NIM,
GitHub, Cloudflare) and for custom OpenAI-compatible profiles you define in the **Providers**
page: a display name, base URL, Bearer or custom header authentication, and a validation path.
For a provider with no adapter, validation is recorded as not available rather than failing.
Profiles are stored encrypted inside the vault, one workspace at a time. A gateway on localhost or a private network, or one that uses
plain HTTP, needs the profile's explicit private-network/HTTP opt-in; such profiles are badged in
the list and the opt-in is written to the audit log.

**How big is the file?**
Your vault is a few hundred kilobytes for a typical set of keys. The application is a few megabytes.

**What language is it written in?**
Rust for the core, TypeScript and React for the interface, packaged with Tauri. See section 15.

**Is the code audited?**
No third-party security audit has been performed. The architecture and the threat model are
documented openly in this repository, including everything it does *not* protect against. Treat it
as a well-built tool, not as a certified product.

**Where do I report a problem or ask a question?**
Open an issue on the
[issue tracker](https://github.com/PersianBearStudio/api-wall/issues). Please include your platform
and the version from the release page.

## 15. For developers

The repository is a Rust workspace with a Tauri shell and a React interface:

```
crates/apiwall-core        domain types, Secret<T>, status vocabulary, redacted errors (no I/O)
crates/apiwall-crypto      Argon2id, HKDF, AES-256-GCM, canonical context, key hierarchy
crates/apiwall-storage     SQLite schema, migrations, repositories (the only crate that runs SQL)
crates/apiwall-providers   adapter trait, hardened HTTP client, SSRF policy, five adapters
crates/apiwall-backup      the encrypted backup container
crates/apiwall-app         use cases and policy; the only crate that composes the others
apps/cli                   `apiwall`, a command-line interface over the same service layer
apps/desktop               Tauri shell and the React interface
docs/                      product, architecture, threat model, schema, formats, ADRs
```

Building from source:

```bash
npm --prefix apps/desktop install
npm --prefix apps/desktop run build
cargo build -p apiwall-desktop --release
```

Running the checks:

```bash
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all -- --check
```

The command-line interface needs no display and is useful on a server:

```bash
cargo build -p apiwall-cli --release
APIWALL_PASSWORD='a long passphrase of several words' ./target/release/apiwall ./my.vault.db init
APIWALL_PASSWORD='...' ./target/release/apiwall ./my.vault.db list
```

Passwords are read from environment variables and never from a command-line argument, so they do
not appear in the process list.

If you are reading the security design, start with `docs/threat-model.md` and the numbered
decisions in `docs/adr/`.

---

## Verification table

Compiling is not the same as working, so this table separates four things: **built** (an artifact
exists), **tested** (automated tests pass), **verified** (somebody actually ran it), and
**published** (it is on the release page). Each release repeats this table with its own results;
the table below records the **v0.2.0** release.

| Platform | Artifact | Built on | Automated tests | Verified by running it |
|---|---|---|---|---|
| **Linux x86-64** | `api-wall-0.2.0-linux-amd64.deb`, `api-wall-0.2.0-linux-x86_64.AppImage` | GitHub Actions, Ubuntu 22.04 | 138 tests; clippy `-D warnings`; rustfmt; plus a smoke test that starts the built binary and keeps it alive for 30 seconds | **Startup smoke test.** The built binary started and stayed running for 30 seconds on the runner. The published Linux artifacts were inspected: the DEB declares `Version: 0.2.0`, and both the DEB and AppImage contain `LICENSE` and `THIRD-PARTY-NOTICES.md` byte-identical to the repository files. The interface was not clicked through |
| **Windows x64** | `api-wall-0.2.0-windows-x64-setup.exe` | GitHub Actions, `windows-latest` | A smoke test starts the built binary and fails if it exits within 25 seconds | **Windows runner.** The application started and stayed running for 25 seconds. The runner has no interactive desktop, so the interface was not clicked through, and the installer was not executed |
| **Android** | `api-wall-0.2.0-android.apk`, `api-wall-0.2.0-android.aab` | GitHub Actions, Ubuntu 22.04 with NDK 27.2 | Installed on an emulator, launched, and checked alive after 25 seconds; signature and permission set inspected | **Android 11 (API 30), Pixel 5 emulator, x86-64.** `adb install` succeeded, the activity launched, and the process was alive after 25 seconds. The APK declares only `INTERNET` plus an AndroidX internal permission |

What this table does **not** claim:

- The 0.2.0 interface was not clicked through on any platform; for this release the checks shown
  are startup smoke tests and artifact inspections.
- Nobody has clicked through the Windows interface. The binary starts; that is all that is proven.
- Nobody has used the Android build on a physical device; the emulator is an emulator.
- The macOS build does not exist.
- No third-party security audit has been performed on any platform.

If a row ever says "not verified", it means exactly that.

## Licence

**API Wall is free software under the GNU General Public License, version 3 or (at your option)
any later version (SPDX: `GPL-3.0-or-later`).** The full licence text is in
[`LICENSE`](LICENSE), with the project's "or later" notice at the top.

In plain language: you may use, study, share and modify API Wall, and if you distribute a modified
version you must do so under the same licence and make its source available. There is no warranty.

The **"or later"** wording means you may choose to comply with GPL version 3, or with any later
version published by the Free Software Foundation. API Wall itself is offered under
`GPL-3.0-or-later`; it does not force a particular later version on you.

### Licence history

| Versions | Licence | SPDX |
|---|---|---|
| **0.1.0** (released 16 December 2026; withdrawn from GitHub 18 December 2026) | MIT | `MIT` |
| **0.2.0 onwards** | GNU GPL v3 or later | `GPL-3.0-or-later` |

The change applies to future versions. **It does not change the licence of copies you already
have.** Version 0.1.0 was published under the MIT licence, and anyone who obtained a copy then
still holds it under MIT and may continue to use, modify and distribute that copy under MIT
terms. The 0.1.0 GitHub release and tag have been withdrawn from this repository, so that
version is no longer offered for download here; copies may still exist in forks, clones, caches
and previously downloaded files. Conversely, code from 0.2.0 onwards is not available under MIT:
it is GPL-3.0-or-later.

The reasoning, the third-party compatibility review and the relicensing authority are recorded in
[`docs/licensing.md`](docs/licensing.md).

### Third-party software

API Wall links several hundred third-party Rust crates and bundles a handful of JavaScript
packages, each under its own licence — mostly MIT and Apache-2.0, with some BSD, ISC, Zlib,
MPL-2.0 and Unicode-3.0. **Those components are not relicensed by this project.** The licence and
notice files shipped with those dependencies are reproduced in
[`THIRD-PARTY-NOTICES.md`](THIRD-PARTY-NOTICES.md), which is generated by
`scripts/third-party-notices.py` and regenerated whenever dependencies change.

The Linux AppImage redistributes GTK and WebKitGTK (LGPL-2.1-or-later) so that it runs on systems
that do not ship them; the Debian packages' `copyright` files are included inside the AppImage.
The `.deb` package does not redistribute those libraries and depends on the system copies instead.
