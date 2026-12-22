# opsec

Finds what your files, repos and PC give away, and whether what you were sent is a trap.
Fourteen commands, no dependencies, Python 3.10 or later. None of them changes your files or
settings. Two ask the internet something: `password` asks a website, without telling it the
password, and `domain` asks Google's DNS about the domain you name. Two write a new file beside
the old one: `clean` and `seal`.

The link check, the photo cleaner and the search for secrets also run
[in the browser](https://gavingimmestad.github.io/lookout/), with nothing to install.

```bash
pip install -e .

opsec check my-repo        # what publishing this folder or git repo would reveal
opsec clean photo.jpg      # a copy without the GPS position, camera and names
opsec seal my-folder       # note every file's fingerprint; later, what changed since

opsec file setup.exe       # is this download what it claims to be?
opsec link                 # where does this link really go? (paste it when asked)
opsec mail message.eml     # is this email a trap?
opsec domain example.com   # can anyone send email that looks like it comes from here?

opsec pc                   # how this computer is set up (Windows)
opsec startup              # what starts with Windows, and who made it
opsec extensions           # what your browser extensions can see
opsec access               # which programs used the camera, microphone or location (Windows)
opsec hijack               # whether something redirects or reads your web traffic (Windows)
opsec wifi                 # which saved Wi-Fi networks are a risk (Windows)
opsec password             # whether a password is in a known breach
```

## check

Looks at the files git would publish (or, outside git, every file in the folder), and at every
line any commit ever added, since deleting a secret from a repo leaves it in the history. Commit
messages and staged changes count too.

- **Secrets**: private keys, tokens for AWS, GitHub, GitLab, Slack, Discord, Google, Stripe,
  Anthropic, OpenAI, npm, PyPI and Hugging Face, JWTs, logins in web addresses, passwords in
  code and settings files, and files that usually hold them, such as `.env`. They are never
  printed in full. A password in code or settings needs a digit in it to be noticed.
- **Hidden in files**: GPS positions, cameras, authors, companies, comment writers and folder
  paths inside photos, iPhone videos, PDFs and Office files.
- **Personal**: email addresses, account names in paths like `C:\Users\you`, the names and
  emails on commits, and your own words: put your name, school or street in `~/.opsec-words`, one
  a line, or point `--words` at a file.

Exits 1 when it finds a secret, 2 when it found none but couldn't read everything, and 0 only when
it read it all and found none.

A clean result means none of these patterns matched, not that nothing is there. It doesn't open
archives, read text in pictures, look at photos deleted from a repo's history, or read past the
first 5 MB of a text file (it says when it stops early).

## clean

Writes `photo.clean.jpg` beside the original and never changes the original. The new file is
checked before it is saved: if anything would be left in it, nothing is written.

- **JPEG, PNG, WebP**: the pixels aren't recompressed, and the photo stays the right way up.
- **Word, Excel, PowerPoint**: author, company, comment and tracked-change names, the folders of
  the workbook and of linked files, and the same for pictures and Office files packed inside. The
  text is left alone. A video or TIFF inside that gives something away can't be cleaned, so then
  no copy is written. Objects from old Office versions (`.bin`) aren't looked into.
- **HEIC and PDF** are checked but not cleaned: export a JPEG, or clean the document the PDF came
  from.

It can't help with what the picture shows, or with a name you typed in the document.

## file

Says where a download came from, who signed it, whether its contents match its name, whether it
runs code, and its SHA-256; `--sha256` compares that with the one its site gives. It catches
`invoice.pdf.exe`, names written back to front, programs dressed as pictures, Office macros and
remote templates, PDFs that start programs, and programs or passwords in ZIP files. The file is
never run. It isn't an antivirus: a clean answer doesn't mean the file is safe.

## link

Reads a link the way a browser does and says which site it really goes to, without opening it. It
catches `paypal.com.secure-login.ru`, `https://paypal.com@evil.ru`, `paypa1.com`, foreign letters
that look like ours, bare numbers, shorteners and links wrapped in other links, and gives the link
back without its tracking. Imitations are caught for about 25 well-known names; for the rest, read
the site it prints. Links wrapped by Outlook, Proofpoint or Google are unwrapped first.

## mail

Takes a saved email. In Gmail: open it, the three dots, Download message. It says whether your mail
server confirmed the sender, and flags borrowed company names, replies that go elsewhere, links
whose text and target differ, forms, and risky attachments. Outlook's `.msg` files aren't read.

## domain

Says whether mail servers are told to refuse fakes of a domain (DMARC), which servers may send for
it (SPF), and where its mail goes. Use it on a domain you own, or on one an email claims to be from.

## seal

`opsec seal folder` writes `folder.sha256` beside the folder, with a SHA-256 for every file. Run it
again and it says which files changed, moved, appeared or went; `--renew` starts over. It also
prints a code for the whole list. Keep that somewhere else: whoever can change the files can change
the list too. `sha256sum -c` reads the same file.

## access and hijack

- `access` lists the programs that used the camera, microphone or location, and when, and
  flags one using it right now or running from Downloads or a temporary folder. Windows keeps the
  record, and programs that run with administrator rights can stay out of it.
- `hijack` looks at what can send your traffic elsewhere: the hosts file, a proxy, DNS servers set
  by hand, and root certificates that didn't come from Microsoft's list. Whoever holds the key of a
  trusted root can read encrypted pages, so one whose key is on this PC is flagged. Antivirus,
  school and work software add roots too: check who it belongs to before removing it.

## startup, extensions and wifi

- `startup` lists startup apps, scheduled tasks and services with the company that signed each, and
  flags those that are unsigned, changed since they were signed, missing, or run a script. Windows'
  own tasks and shared services are left out.
- `extensions` lists what each extension in Chrome, Edge, Brave, Vivaldi and Opera is allowed to do.
  It reads their settings only, not your history or passwords. Firefox isn't covered.
- `wifi` flags saved networks with no password that this PC joins by itself, hidden ones, and ones
  with outdated security. It never asks Windows for the passwords.

## pc

Reads the firewall, antivirus, disk encryption, Secure Boot, UAC, Remote Desktop, SMBv1 and
whether networks are trusted, lists the programs that listen beyond this PC, and looks for SSH
keys without a passphrase and logins saved in plain text. It changes nothing and needs no
administrator. Outside Windows only the keys and logins are checked.

## password

Asks [Have I Been Pwned](https://haveibeenpwned.com/Passwords) without sending the password: only
the first 5 of the 40 characters of its SHA-1 leave this computer, and the match is made here.

## Tests

```bash
python -m pytest
```
