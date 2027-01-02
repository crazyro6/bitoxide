# App tests

Only with made-up accounts and the test servers on this computer (see `../../core/tests/README.md`). They open no window and do not touch the real clipboard.

- `cargo test`: those that need no server.
- The rest go one at a time, because the interface only supports one loop per process: `cargo test a_whole_day -- --ignored`, and the same with `dialogs_and_item_types`, `two_devices`, `other_ways_to_log_in`, `from_the_list`, `import_export`, `import_alias_and_keyboard`, `archive_attach_and_send`, `several_accounts`, `many_items`, `organizations_on_screen`, `lock_when_idle`, `new_version`, `company_account`, `icons_and_languages`, `unlock_with_pin_and_hello` and `with_other_apps`. The Windows Hello ones use a fake one.
- `cargo test types_in_the_right_window -- --ignored`: this one does bring a window to the front for a moment and types in it.
- With `SCREENSHOTS=<folder>` they save each screen to a `.ppm` file.

## By hand, without a real account

1. In `core`: `cargo run --features tests --example made_up_account -- account.json` creates an account with 40 items on the test server.
2. Open the app with `--data <empty folder>` and log in at `http://127.0.0.1:8087` with the details in that file.

`sample.kdbx` is written by the core test `keepass_alias_and_export_with_attachments` when given `SAVE_KDBX=<file>`. Its password is `opens`.
