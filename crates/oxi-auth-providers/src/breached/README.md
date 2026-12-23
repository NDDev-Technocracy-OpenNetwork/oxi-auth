# Breached passwords in a local file

A new password is compared with a list of passwords known from breaches. The list is a file on the
server. Nothing about the password leaves the server, not even a part of its hash.

## The file

| Part | Content |
|---|---|
| 8 bytes | signature `OXIAUTHB` |
| 4 bytes, little-endian | format version, now 1 |
| 4 bytes, little-endian | length of the header |
| header, JSON | list kind, source, collection date, threshold, collected parts, number of entries, filter parameters |
| 2 bytes per slot, little-endian | fingerprints of a `BinaryFuse16` filter |
| 32 bytes | SHA-256 of everything before it |

The key of a password is the first 64 bits of the SHA-1 of its NFC form in UTF-8, exactly the text
that Argon2id hashes. Case and spaces matter.

The server reads the file once at startup, straight into the memory it keeps. It refuses to start
when the file is missing, empty, cut, changed, of another version, or not collected to the end, and
says which of these it is. Every start prints one JSON line with the date, threshold, number of
entries, and SHA-256, so a delivery can be compared with what was sent. The checksum finds damage.
It does not stop somebody who can already replace files on the server.

A listed password is always found. An unlisted one is refused by mistake about once in 65 000
checks. Typing it again gives the same answer; any other password works.

## Commands

```sh
# Collect the public list. After an interruption run the same command again.
oxi-auth-server breach-file collect --work-dir /data/parts --out /data/breached.bin

# Read a file the way the server does.
oxi-auth-server breach-file check --file /data/breached.bin

# Start the server.
OXI_AUTH_BREACH_FILE=/data/breached.bin oxi-auth-server
```

Collecting everything means 1 048 576 requests and about 84 GB of traffic. At the default 50
requests per second it takes about 6 hours. Collected parts need about 0.6 GB of disk, and building
the filter for 80 million entries needs about 2.4 GB of memory. Do it on one cloud server and deliver
the finished file, about 180 MB; project servers never collect.

To update, collect into an empty work directory, deliver the new file, and restart the server. The
file is replaced by renaming, so a running server is not disturbed.

## Development and tests

`testdata/breached-test.bin` is a tiny file marked as a test list. One line is enough to start a
real server:

```sh
OXI_AUTH_BREACH_FILE=crates/oxi-auth-providers/testdata/breached-test.bin
```

With it every start prints a warning, and `/readyz` reports `"breached_passwords": "test_list"`
instead of `"ok"`. It protects nobody and must not be delivered to a project.

## Terms of the public list

The source is Pwned Passwords by [Have I Been Pwned](https://haveibeenpwned.com/). Read on
22 December 2026.

[Terms of Use](https://haveibeenpwned.com/TermsOfUse), last updated on 27 October 2026:

> Pwned Passwords (including the range API and downloadable hash sets) and the unauthenticated
> breach catalogue endpoints (including /breaches, /breach/{name}, /latestbreach and /dataclasses)
> may be used for any lawful purpose, including within commercial products and for the benefit of
> third parties. The third-party, resale and Permitted Purpose restrictions in these Terms don't
> apply to them; the restriction on building a substantially similar service continues to apply.

> Attribution isn't required for Pwned Passwords;

The same terms list among the things that are not permitted:

> modifying, reproducing, revising, transmitting, distributing, reverse engineering or altering our
> Services or HIBP Data, including redistributing your API Key or other login details, or its
> configuration, to any other party;

[API documentation](https://haveibeenpwned.com/API/v3):

> In order to help maximise adoption, there is no licencing or attribution requirements on the
> Pwned Passwords API, although it is welcomed if you would like to include it.

> There is no rate limit on the Pwned Passwords API.

What follows from this:

- keeping the list and using it in a commercial product is allowed;
- naming the source is not required, the file names it anyway;
- **not settled:** whether a file derived from the list may be placed on the servers of clients. The
  first quote allows use "for the benefit of third parties", the third one forbids distributing
  "HIBP Data" and does not mention Pwned Passwords as an exception. The owner of the product decides
  this before the first delivery.
