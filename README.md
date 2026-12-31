<h1 align="center">Fogat Edge</h1>
<p align="center">The servers behind <code>xero.lol</code>, the public addresses of <a href="https://github.com/raimondarias/Fogat">Fogat</a>.<br>By <a href="https://www.xerohost.net">XeroHost</a>.</p>

This is the code that runs on our side when you share a Minecraft server with
Fogat. It is here so that anybody can read what it does with your connection.

## Does this open my computer to the internet?

No port of your router is opened, and players never learn your home address.

Your Fogat makes **one connection out** to us. When somebody joins
`name.xero.lol`, their connection comes to our machine and we pass it along that
one. Fogat then takes it to **your Minecraft server and nothing else**: not your
files, not your network, not another program. If you give a server a port of its
own or share its web map, those go to that port and that map only. Fogat decides
it on your computer, so it does not depend on trusting us. Turn the address off,
or close the server, and there is nothing left to reach.

What remains is what any public Minecraft server has: those who join can play on
it. Use the whitelist if it is only for friends, keep online mode on, and only
install plugins and mods you trust, since they run on your computer.

```
player ──► name.xero.lol (edge) ◄── one connection out ── Fogat ──► your Minecraft server
phone  ──► app.xero.lol  (relay) ◄── one connection out ── Fogat
                         auth: who owns each name
        catalog.xero.lol (catalog) ◄── Fogat ──► CurseForge, with our key kept here
```

## What we can see and what we keep

| | What passes | What is kept |
|---|---|---|
| **Playing, Bedrock** | Encrypted between the player and your server. We see addresses and sizes. | Nothing |
| **Playing, Java** | Encrypted between the player and your server in online mode. The first packets, with the player's name and the address they typed, are not, as on any Java server. **With online mode off, Minecraft encrypts nothing**, so whoever carries it could read it: us, or any network on the way. | Nothing |
| **Web map, extra ports** | The map travels over HTTPS up to our machine and through Fogat's encrypted connection from there: we could see it, and so can anybody with its link. Extra ports are passed as they come. | Nothing |
| **Invitations** you create | Opening `name.xero.lol` in a browser asks your computer for the server's name, version and mods, over HTTPS and Fogat's encrypted connection: we could see it, and so can anybody with the address. The mods are downloaded from Modrinth, not from us. | Nothing |
| **CurseForge** mods, plugins, modpacks, worlds, data packs and Bedrock content | Searches, versions and downloads go through `catalog.xero.lol`. We ask CurseForge with our server-side API key and stream the file to you; the key stays on our machine and is never sent to your computer. | Nothing. Searches, answers and files are not cached, in memory or on disk |
| **The phone** | Encrypted between the phone and your computer with the Noise protocol. The relay sees identifiers, sizes and times. | Nothing |
| **Names** | | The name, its region and ports, the public key of your computer and the day it was last used |
| **Account** (optional) | | Your username, the password as an Argon2id hash, digests of the recovery codes, and the label and public key of each computer. With Discord, your Discord id and name |
| **People you give access to** a server | What they do travels like the phone, encrypted up to your computer, which decides what each one may do | Their Discord id and name, your Discord name, the server's name and type, the permissions you chose, and a digest of the secret of each browser they signed in with. Removing the access deletes the invitation |
| **Comments** you send | | They go to our private Discord channel, with the files you attach |

- No email address, no real name, no analytics and no advertising.
- Players' addresses are only held in memory, to stop whoever insists too much,
  and to tell your own server who is joining.
- Access logs are off. If something fails, the web server's error log may name
  the address it failed for.

Deleting the account in Fogat deletes its row, computers and codes. Its names
wait 14 days before anybody else can take them, so that nobody receives your
players by surprise.

## How it is protected

- **Your computer's key never leaves it.** It signs each request and each
  connection, so what the server hands out is useless to anybody else.
- **Passwords**: Argon2id, 64 MiB and three rounds for each guess, with a salt
  of their own. Tries are limited by address and by account.
- **The database** is encrypted as a whole (SQLCipher, AES-256). Its key is in
  another file, so a copy of the database alone says nothing.
- **Each service has a user of its own**, without privileges and shut in by
  systemd. The one everybody can talk to cannot read the accounts.
- **Permissions of a phone are checked on your computer**, for every message.
  It never gives a terminal: only the console of Minecraft and plain settings.
- **Web maps** may only have the pages that BlueMap and Dynmap published,
  compared byte by byte, so that nobody can put a false sign-in page at a
  `xero.lol` address. Invitations are a page of ours, and what a computer says
  only ever appears in it as plain text.

And its limits, which are just as true:

- Encryption of the database protects copies of it. Somebody in full control of
  the machine could read what the service itself can read.
- The phone app is served from `app.xero.lol`. Whoever controlled that machine
  could serve a different one, also to the apps for Android and iPhone, which
  open that same address. Remove a phone in Fogat and it is out at once.
- This code lets you see what we wrote, but no code can prove what a machine of
  somebody else is running. If you would rather not rely on us, Fogat also works
  with playit.gg, with a port you open yourself, or only at home.

Found a hole? Please tell us in private, through
[Security → Report a vulnerability](https://github.com/raimondarias/fogat-edge/security/advisories/new).

## What is here

| Folder | |
|---|---|
| `edge` | Takes players to the right computer: Java, Bedrock, ports, maps and the data and pictures of invitations |
| `auth` | Names, ports and the optional account |
| `relay` | Joins each computer with its phones |
| `catalog` | CurseForge searches, versions and downloads for Fogat, with the API key kept on our machine |
| `deploy` | How it is installed on the server |
| `tests` | The whole of it on one machine |

What both sides say to each other is in Fogat:
[`fogat-protocol`](https://github.com/raimondarias/Fogat/tree/main/crates/fogat-protocol).

## Build it

It takes the protocol from Fogat, which goes in the folder next to it:

```sh
git clone https://github.com/raimondarias/Fogat
git clone https://github.com/raimondarias/fogat-edge
cd fogat-edge
cargo test
cargo build --release
```

You need [Rust](https://rustup.rs), a C compiler and Perl, which SQLCipher asks for.

To serve CurseForge for Fogat, build the catalog and run `deploy/catalog.sh` on
the server after `install.sh` and `domain.sh`. It asks for the owner's
CurseForge API key without showing it, keeps it in `/etc/fogat/curseforge.key`
(readable only by the catalog service) and serves `https://catalog.xero.lol`:

```sh
cargo build --release -p fogat-catalog
```

## Licence

[GPL-3.0](LICENSE), like Fogat. Not an official Minecraft product. Not approved
by or associated with Mojang or Microsoft.
