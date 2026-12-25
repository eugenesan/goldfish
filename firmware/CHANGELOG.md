# Goldfish changelog

What changed in each firmware release. A release's section here becomes the
top of its GitHub release, and Dove's firmware update links to that page.
`.github/workflows/release.yml` refuses a `v*` tag without a `## <tag>` section.

Each section is one sentence on what the release brings, then a list. The
release adds a link to every commit since the previous one, so the list stays
short.

Written once per release, not per PR: draft the section from
`git log <last tag>..HEAD -- firmware/` and the site changelog
(`changelog/index.html`), keep only what a user would notice, and merge it in a
small release PR before pushing the tag.

## v0.6.0 · 25 December 2026

Back up a seed for steel, 24-word seeds, a keyboard on its side, multisig from
Coldcard's setup file, and a scanner that shows what the camera sees.

- **Back up** in Options opens a menu: **SeedQR**, **Word numbers** (each
  word as its number, 0001 to 2048) and **Hole punch**, which draws every
  steel washer's dots for a center punch.
- **Enter words** takes a word by its number: **Type by 123** in the menu at
  the top right, then four digits offer the word. That reads a steel backup
  back with Goldfish alone.
- **24-word seeds**: the same menu on New seed and Enter words has **Seed
  words 12 | 24**. A new one takes 99 dice rolls or 256 coin flips, and Enter
  words switches at any word without losing what you typed.
- **Typing words and passphrases** works in landscape: **Turn screen** in the
  menu turns Enter words or Passphrase on its side, with keys about a third
  wider. What you typed stays.
- **A new seed** ends with two buttons on Seed ready: **Test backup**, to
  type the words back in from what you wrote, and **Use now**, to load it
  without that test. Both ask first. Back during dice rolls or coin flips
  asks before dropping them.
- **Multisig** also loads from the setup file Coldcard made, which other
  wallet apps export too, as plain text or an animated QR, with the same
  checks as a descriptor. The wallet's screen shows the first address on
  top.
- **Scanning** outlines the QR code the camera sees, amber while it can't be
  read and green once it is, and says "Can't read this QR yet" when it stays
  amber.
- **Scan seed** photographs written words only after you tap the shutter and
  hold still, and a stray mark or a row number no longer moves the words out
  of their places.
- **Slide to sign** takes a slide: a tap at its right end no longer signs.
- **Signed**: in full screen, zoom the QR out for finer squares or in for
  larger ones, to suit your webcam.
- **Your public key**, on Connect wallet and Multisig's Show public key, is
  written as a plain `xpub` (`tpub` on testnet) with its fingerprint and
  path. It is the same key.
- **Checking a release**: this one is built in a pinned Docker image, and
  [REPRODUCIBLE.md](https://github.com/getAlby/goldfish/blob/master/REPRODUCIBLE.md)
  has you build it in the same image and compare the hash.

## v0.5.2 · 12 December 2026

Dove can update Goldfish again. The firmware is the same as v0.5.1.

- **Update Goldfish in Dove** works again. v0.5.1 also shipped a test
  firmware next to Goldfish, and Dove refused a release with two firmware
  files. Releases now hold only Goldfish.

## v0.5.1 · 11 December 2026

A safer multisig setup, no payments to addresses nobody can own yet, the kit's
camera the right way up, and big transactions that go back to your wallet
faster. These are the changes meant for v0.5.0, whose release build failed, so
it was never published.

- **Multisig**: loading a wallet shows how each cosigner's key ends and asks
  you to check its first address on another cosigner too, so you'd notice if a
  wallet app slipped in a key of its own.
- **Review** refuses a payment to a kind of address bitcoin doesn't use yet
  (a segwit version with no spending rules), since coins sent there could be
  lost.
- **Camera**: the camera in Waveshare's kit shows its picture the right way
  up. If another camera shows it upside down, tap the rotate button on the
  scan screen.
- **Review** names your own addresses as your wallet app does (Receive
  address #5, Change address #2), and when it can't sign several coins it
  says what the wallet app left out.
- **Wallet options** are grouped by what each row works on, with the ones you
  need most first. Network is a plain choice of mainnet or testnet (which also
  serves signet).
- **Connect wallet and Multisig's Show public key** say "Tap for extra
  details", and a tap anywhere on the screen shows the fingerprint, path and
  whole key.
- **Signed**: a big transaction goes back to your wallet app in fewer QR
  frames.
- **Scan seed** takes a Compact SeedQR only from a QR in byte mode, as
  SeedSigner does, so a short QR of numbers or capital letters is no longer
  mistaken for a seed.

## v0.4.0 · 3 December 2026

Sign with a child seed, plus stricter checks in Review and Verify address.

- **Child seed** can sign right away: Use it swaps your seed for the child, so
  there are no words to write down. Export hands it to another wallet as its
  words or a QR.
- **Review** refuses a payment to a script that has no address, since it
  couldn't show you where the coins go.
- **Verify address** doesn't verify a single-key address while a multisig
  wallet is loaded.
- **Multisig**: a descriptor nested deeper than `wsh(sortedmulti(` is refused
  before it's parsed.
- **Scan**: the scanned QR's data is wiped after use.
- **Scan seed** reads written rows that blur runs together.

## v0.3.0 · 1 December 2026

Review is stricter when you spend more than one coin
or pay change to an odd place, and the seed is wiped more thoroughly on Forget.

- **Review**: spending more than one coin needs each coin's previous
  transaction, so false amounts can't hide a fee. Change past where a wallet
  app looks is shown with a warning and its path; change in another account is
  refused. Inputs mixing mainnet and testnet are refused.
- **Multisig** has its own screen in Wallet options: load a wallet, show your
  key, or leave it.
- **Scan QR** zooms in when you tap the picture, so a descriptor printed on
  paper reads too.
- **Typing words and passphrases** is easier to get right: keys act when you
  lift your finger, Back keeps the word you entered, and a passphrase has Clear.
- **Scan seed** reads in dimmer light.
- **Forget** also wipes the last QR shown and freed screen memory.
- **Buttons** no longer shrink while pressed, which could freeze the device.

## v0.2.0 · 30 November 2026

Handles some malformed QR codes safely (found by
fuzzing), and reads handwritten backups far better.

- **Load a seed** reads your handwritten backup first: hold the page up to the
  camera and keep still. One scan screen takes a SeedQR or written words; a
  shutter button takes the picture when you're ready, and in dim light it asks
  for more light.
- **New seed** spots dice rolls or coin flips that look made up and asks if you
  really rolled them.
- **Bigger transactions**: up to 16 outputs and 16 KB; Review flags a fee that
  looks too high, and says why when it can't sign and what to change.
- **Signed QR** fills the screen on tap at the lowest brightness, so a webcam
  reads it in a dim room.
- **Keyboards** show the key under your finger above it.
- **Scan** handles some malformed QR codes safely, found by fuzzing.
- **Blub.** Leave Goldfish alone for a minute and the goldfish comes out for a
  swim.

## v0.1.0 · 23 November 2026

The first release.

- Sign single-sig and 2-of-3 multisig transactions from QR codes; the seed
  lives in memory only.
- New seeds from dice, coin flips or words drawn from a hat; backups as a
  SeedQR card or as words; passphrases, child seeds (BIP-85), amounts in ₿, and
  Verify address.
