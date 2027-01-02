# Core tests

Only with made-up accounts and local servers, except `internet_`, which sends made-up data to bitwarden.com and bitwarden.eu.

1. On Ubuntu (WSL), as root: `sh tests/servers.sh`. It starts three Vaultwarden servers, a fake mailbox and a made-up company for SSO.
2. `cargo test -- --include-ignored --skip official_`

## With the official app

The `official_` steps go in order. `BITOXIDE_OFFICIAL` is the exchange folder; with `BITOXIDE_OLD=1` the old encryption is used.

1. `official_1` creates the account and 8 items. The login details end up in `account.json`.
2. Log in to the official extension, export as unencrypted JSON to `exported.json` and run `official_2`.
3. Import `import.json` in the extension and run `official_3`.
4. In the extension: restore "in the trash", trash "our note", rename the folder "Theirs" to "Renamed by the official app" and delete "Ours". Run `official_4`.

## With the bitwarden.com test account

`cargo run --example check_account` asks for the API key and the password, and deletes what it creates.

## Files in `official`

- `account-v1.json` and `account-v2.json`: taken from `libs/importer/src/importers/spec-data/bitwarden-json/account-encrypted-v*.json.ts`, at github.com/bitwarden/clients (GPL-3.0). The account and the private keys they hold are its public examples, nobody's.
- `onepassword.json`: the examples in `libs/importer/src/importers/spec-data/onepassword-1pux`, at the same place, joined in one file and without what is not read.
- `openssl-*.json`: made with `encrypt_with_openssl.sh`, without our code.
- `open_with_openssl.sh export.json password`: opens one of our exports with nothing but OpenSSL.
