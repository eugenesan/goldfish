#pragma once
#include <stddef.h>
#include <stdint.h>
// Shared UI and app logic. Runs on the board and in the desktop simulator;
// nothing in src/app may touch hardware directly.
//
// Flow (one seed in RAM):
//   Home -> Scan seed: written words (below; a SeedQR is read when seen) -> Wallet: the fingerprint, Scan QR, Wallet options
//   Wallet -> Scan QR: one scanner for a transaction or an address
//        transaction -> Review -> each output -> Swipe to sign -> Signed QR -> Wallet
//        address -> searching -> verified / not from this seed
//   Wallet -> Wallet options -> Connect wallet | Passphrase | Multisig | Back up | Child seed |
//        Network | Wipe
//   Passphrase (optional, BIP-39) -> keyboard -> confirm the text -> Wallet with the passphrase's fingerprint
//   Connect wallet: the single-key key's QR; tap it for fingerprint, path and the whole key
//   Wallet options -> Network (Mainnet / Testnet) for that key, RAM only
//   A confirmation over the screen comes before: a passphrase is applied or removed, the key
//        switches network, the words entered so far are dropped, a multisig wallet is left
//   Wallet options -> Multisig (a screen, not a mode):
//        none loaded: Load multisig (the scanner) | Show public key (BIP-48, the Network setting's network)
//        one in use: its M of N, fingerprints and first address | Show public key (the one at the
//        descriptor's path) | Leave multisig (asks first; forgets the descriptor, not the seed)
//   Multisig wallet: the wallet's descriptor QR on the scanner (from Multisig, or Scan QR)
//        -> Multisig wallet (M of N, key fingerprints, first address) -> Use wallet
//        -> back to where the scanner came from; Scan QR now takes its transactions / addresses
//        One at a time: while one is in use the scanner refuses another. Not one of its keys
//        and no passphrase set: asks once whether there is one (-> Passphrase -> the scanner)
//   Home -> Enter words (12) -> one screen per word (Back shows the word entered
//        there), by its letters or its number, 0001 to 2048 -> Wallet
//        The three dots at the right of its bar open a menu: Turn screen (on its side, wider
//        keys, and back), Seed words 12 | 24 (at any word, words kept) and Type by abc | 123
//        (letters or word numbers)
//   Passphrase, the other screen with a keyboard: Turn screen in its three dots' menu too;
//        every other screen is upright
//   Scan seed -> the shutter, then held still on written words (a photo of the backup)
//        -> (hold still: a second, sharper picture) -> Words found (the photo, each
//        word boxed) -> Read (or Retake: back to Scan seed) -> Reading words -> Check words (12 or 24, from how many were found): the
//        words in order, "?" where unread; tap one -> its picture -> Change /
//        Remove / Add a word before (keyboard, then back to the list) -> "Matches
//        my backup" once there are 12/24 words with a valid checksum -> Wallet
//   Home -> New seed (12 words; Seed words 12 | 24 in the three dots' menu) -> dice rolls | coin flips | draw words + coins for the last
//        -> (rolls or flips look made up? start over, or "I really rolled these")
//        -> offline warning -> write down the words -> Seed ready: Test backup (asks: all written down?
//        -> Enter words: types it in again from the backup, which tests it) | Use now (asks: the backup is untested -> Wallet)
//   Wallet options -> Back up -> Words -> the words on one list, as after New seed
//        -> SeedQR -> a QR card: whole SeedQR, each block,
//        optional card check
//        -> Word numbers -> each word's place in the BIP-39 word list (1 to 2048), for metal
//        -> Hole punch -> You need | Word numbers | How it works | Start at the top | The back
//           -> each washer's front (the word's number as dots), then its back (the word's place)
//   Home -> tap the version -> Update firmware? -> Restart: the board's ROM
//        bootloader, a USB drive for firmware.uf2 (only with no seed loaded)
//   Wallet options -> Child seed (BIP-85): child number -> Child #n (its fingerprint)
//        -> Use it: the child replaces the loaded seed -> Wallet (CHILD #n chip)
//        -> Export: Words -> the New seed flow from the warning on (words,
//           Seed ready, which offers Use it too)
//           Phone wallet | Signing device -> warning -> the child as a
//           Standard | Compact SeedQR -> Done

enum UiScreen {
    UI_HOME,
    UI_SCAN_SEED,        // written words, the shutter then held still (a SeedQR works too)
    UI_WALLET,           // home once a seed is loaded: fingerprint, Scan QR, Wallet options
    UI_PASSPHRASE,       // BIP-39 passphrase keyboard, from Wallet options
    UI_WALLET_OPTIONS,
    UI_SCAN,             // a transaction to sign or an address to verify (or a descriptor)
    UI_EXPORT_XPUB,
    UI_ADDRESSES,        // browse receive and change addresses
    UI_NETWORK,          // network for Connect wallet's key, from Wallet options
    UI_WIPE_CONFIRM,
    UI_PSBT_ERROR,
    UI_PSBT_OVERVIEW,
    UI_PSBT_OUTPUT,      // one screen per output, see ui_output_index()
    UI_PSBT_SIGN,
    UI_PSBT_SIGNED,
    UI_VERIFY_RESULT,    // shows progress while searching, then the result
    UI_NEW_SEED,         // how to make a seed of 12 or 24 words
    UI_ENTROPY_DICE,
    UI_ENTROPY_COINS,
    UI_ENTROPY_SUSPECT,  // all rolls/flips in and they look made up: start over, or use them anyway
    UI_ENTER_WORDS,      // one screen per word
    UI_BACKUP_WARNING,
    UI_BACKUP_WORDS,     // all the words on one scrolling list
    UI_BACKUP_QR,        // the whole SeedQR
    UI_BACKUP_BLOCK,     // one 5x5 block per screen
    UI_BACKUP_SCAN,      // scan the hand-made card; must hold the same seed
    UI_BACKUP_OPTIONS,   // Back up: SeedQR | Word numbers
    UI_BACKUP_NUMBERS,   // each word's place in the BIP-39 word list, 1 to 2048
    UI_BACKUP_DISK,      // MicroSeed disk layout: standard or compact, side by side
    UI_BACKUP_PUNCH_INTRO, // hole punch: what it takes and how it works, five pages
    UI_BACKUP_PUNCH,     // hole punch: one side of one washer, as dots
    UI_SEED_READY,       // end of New seed: fingerprint, Test backup or Use now (a child: Use it or Done)
    UI_CHILD_INDEX,      // BIP-85 child seed: child number keypad, 12 words
    UI_CHILD_READY,      // the child's fingerprint: Use it, or Export
    UI_CHILD_EXPORT,     // where the child goes: Words, Phone wallet, Signing device
    UI_CHILD_QR,         // the child as a SeedQR: Standard for a phone, Compact for a signing device
    UI_MULTISIG,         // a scanned multisig descriptor, to check before it is used
    UI_MULTISIG_OPTIONS, // Multisig, from Wallet options: scan the wallet, show my key, the wallet in use
    UI_MULTISIG_KEY,     // this seed's key for a multisig wallet, from the Multisig screen
    UI_PAGE_FOUND,       // the page's photo with the words found boxed: Read or Retake
    UI_PAGE_READING,     // progress while the page's words are read
    UI_PAGE_REVIEW,      // the words found, as one list to check against the backup
    UI_PAGE_WORD,        // one of them: its picture; change, remove, or add one before it
    UI_UPDATE,           // restart into the USB bootloader (historic simulator screen; no Home tap)
    UI_HOME_MENU,        // hamburger menu: PowerOff, SeedKeeper
    UI_POWER_OFF,        // confirm power-off: wipe RAM, then platform_power_off()
    UI_SK_PIN,           // SeedKeeper PIN text keyboard (4..16 characters)
    UI_SK_BUSY,          // "Tap the card..." prompt; runs the card operation
    UI_SK_ERROR,         // card error with Back
    UI_SK_TEXT,          // generic read-only result page (info, identify, saved/deleted)
    UI_SK_LOAD_LIST,     // SeedKeeper load: choose a mnemonic secret
    UI_SK_LABEL,         // SeedKeeper save: label for the card backup
    UI_SK_HUB,           // SeedKeeper maintenance hub
    UI_SK_SECRETS,       // hub: card secret list
    UI_SK_SECRET,        // hub: one secret's properties + Delete
    UI_SETTINGS,         // hamburger settings: brightness, screensaver, session timeout
    UI_SETTINGS_BRIGHTNESS,
    UI_SETTINGS_SCREENSAVER,
    UI_SETTINGS_SESSION,
    UI_ABOUT,            // hamburger About: version, battery, Analyze Device at the end
    UI_SK_CARD_CONFIRM,  // first card login this boot: show identity, confirm before PIN
};

void ui_build();
#ifdef GOLDFISH_NEXUS_TARGET
void ui_dev_scan_stats(char *out, size_t n);
void ui_dev_set_preview_ms(unsigned ms);
#endif               // shows the home screen
// Physical power button (Nexus main loop / simulator test hook): short press
// <400 ms fast-forwards the screensaver idle counter to 0 (normal saver path
// on Home/Wallet, no lock/wipe); long press >=400 ms opens the PowerOff page.
void ui_power_button_short();
void ui_power_button_long();
// Restarts into the RP2350's USB bootloader; never returns. One per target.
void platform_reboot_to_bootloader();
// goldfish-nexus (task 0 hook): power off after the seed/PSBT have been
// wiped.  On the Nexus this becomes the supervisor exit -> wipe reboot; the
// simulator exits so the power-off flow can be exercised headlessly.
void platform_power_off();
// Backlight in percent (100 = full). One per target.
void platform_backlight(int percent);
// The display was set to 320x240 (on) or back to 240x320: turn the panel and
// the touches to match. On: the upright screen's right edge is the top. One per target.
void platform_landscape(bool on);
void ui_goto(UiScreen s);
// Brightness panel (drag down from the top edge on any screen): open or close it.
void ui_brightness_panel(bool open);
UiScreen ui_current();
bool ui_scanning_multisig();   // the wallet scanner was opened to load a descriptor
// Screensaver (a minute untouched on Home or Wallet): the goldfish swims about, now and then a thought. Any tap closes it.
void ui_screensaver(bool open);
bool ui_screensaver_active();

// For the simulator's scripted run: the same actions as the on-screen controls.
void ui_confirm(bool yes);     // the confirmation over the screen: its own button, or Cancel
void ui_next_output();         // "Next" on an output screen
bool ui_swipe_sign();          // completes the swipe; false if signing failed
void ui_qr_full_screen();      // tap the signed QR: full screen, or back
void ui_qr_zoom(bool in);      // the full-screen QR's zoom buttons: larger or smaller squares
void ui_scan_zoom();           // Scan QR: tap the picture or its chip, 1x <-> 2x
bool verify_done();            // the address check has a result
void ui_multisig_use();        // "Use wallet" on the Multisig wallet screen
void ui_key_details();         // tap the key's card (Connect wallet, multisig key): QR <-> its text
// Start UI_ENTROPY_DICE, _COINS or UI_ENTER_WORDS; draw: the words are a new seed (last word from coins).
void ui_seed_entry(UiScreen method, int words, bool draw = false);
void ui_backup_options();      // Wallet options -> Back up
void ui_backup_loaded();       // Back up -> SeedQR
void ui_backup_numbers();      // Back up -> Word numbers
void ui_backup_disk();         // Back up -> Disk
void ui_backup_punch();        // Back up -> Hole punch
void ui_punch_next();          // hole punch: the next page, side or washer; after the last, out
void ui_punch_prev();          // hole punch: one back
void ui_entropy_input(char c); // a dice key ('1'..'6') or coin key ('1' heads, '0' tails)
void ui_entropy_accept();      // "I really rolled these" on the made-up warning
void ui_entropy_restart();     // "Start over" there
bool ui_enter_word(const char *word);           // tap the suggestion for this word
bool ui_words_accept();                         // "Accept" on the checked words list: loads the seed
void ui_word_key(const char *key);              // a key there by its label: a letter, a digit or "Del"
void ui_words_numbers(bool on);                 // Type by abc | 123 in that menu
void ui_words_menu();                           // the three dots on New seed, Enter words and Passphrase: the menu
void ui_backup_next();         // "Next part"
// The backup QR as drawn on screen (qrcodegen buffer), nullptr if none. For
// the simulator, which scans exactly this as the hand-made card.
const uint8_t *ui_backup_qr();
// "OK" on the child number screen: derive the BIP-85 child, show Child #n.
void ui_child_seed(uint32_t index);
// "Use it" on Child #n or on a child's Seed ready: load the child (in place of the seed).
// "Use now" on a new seed's Seed ready: ask before loading it, since its backup is untested
// (ui_confirm(true) then loads it).
void ui_seed_use();
// "Test backup" on a new seed's Seed ready: ask whether all of it was written down
// (ui_confirm(true) then forgets the seed and opens Enter words).
void ui_seed_test();
// A row of Export child #n: the warning, then the child's QR or its words.
enum ChildExport { CHILD_WORDS, CHILD_PHONE, CHILD_DEVICE };
void ui_child_export(ChildExport how);
void ui_shutter();             // Scan seed's shutter: armed, the picture is taken once the view holds still; again: disarmed
bool ui_page_read();           // take the picture on Scan seed now; false if there's none
bool ui_page_found_read();     // "Read" on Words found: false if nothing was found
int ui_page_count();           // words on the Check words list
int ui_page_slot(int i);       // its word i (BIP-39 index), -1 if unread
void ui_page_open(int i);      // tap row i: its own screen
void ui_page_type();           // there: "Change" / "Type it" (keyboard, then back to the list)
void ui_page_insert();         // there: "Add a word before this"
void ui_page_remove();         // there: remove it from the list
void ui_page_add();            // on the list: "add a word" at the end
bool ui_page_confirm();        // "Matches my backup": loads the seed; false if not ready
int ui_page_suggestion();      // on the last word's screen: the word that fits the checksum, or -1
void ui_page_use_suggestion(); // tap it
int ui_page_guess();           // on an unread word's screen: its best guess (not sure enough to fill in), or -1
void ui_page_use_guess();      // tap it
void ui_child_digit(int k);           // a keypad digit 0-9, or -1 for Del
const char *ui_child_number();        // the child number as typed
// A key of the passphrase keyboard, by its label: one character, or "space",
// "Del", "abc", "ABC", "123", "#+=", "OK" (asks to confirm, then derives the key); "Clear" for the control
// in the field that empties it.
void ui_passphrase_key(const char *key);
// Turn screen in Enter words' and Passphrase's menu: landscape, and back.
void ui_turn();
// SeedKeeper flow helpers (tests/scripted screenshots use these like ui_word_key).
void ui_sk_pin_key(int k);            // ASCII char code (legacy 0..9 digit), -1 for Del
void ui_sk_pin_ok();
void ui_sk_card_confirm();            // Check card screen "Send PIN"
void ui_sk_label_ok(const char *label);
void ui_sk_choose_secret(int row);
void ui_sk_begin_load();              // start SeedKeeper load/new/save at its PIN screen
void ui_sk_begin_new();
void ui_sk_begin_save();
void ui_sk_hub_begin();
void ui_sk_hub_identify();
void ui_sk_hub_list();
void ui_sk_hub_info();
void ui_sk_hub_setup();
void ui_sk_hub_change_pin();
void ui_sk_hub_reset();
void ui_sk_secret_open(int index);
void ui_sk_cancel();
void ui_dev_scroll(int dy);          // dev shell: scroll current screen's scrollable area
// Settings state is RAM-only (stateless signer); exposed for sim/test hooks.
bool ui_analyze_ready();              // About worker done and rendered (simulator shots)
void ui_settings_set_session_timeout(unsigned seconds);
unsigned ui_settings_session_timeout();
