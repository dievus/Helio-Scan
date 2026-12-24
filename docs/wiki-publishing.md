# Publishing the Wiki

The complete wiki source lives in [`wiki/`](../wiki).

GitHub does not create the `Helio-Scan.wiki.git` repository until the first
wiki page exists. To publish:

1. Open <https://github.com/dievus/Helio-Scan/wiki>.
2. Create the first page, for example **Home**, with a placeholder body.
3. Publish it.
4. From a machine with GitHub credentials, run:

```bash
./scripts/publish-wiki.sh
```

The script copies every page from `wiki/` into the GitHub Wiki repository,
including `_Sidebar.md` and `_Footer.md`. You can pass an explicit wiki clone URL
as the first argument when needed.

The repository stores the wiki source in `wiki/` so changes can be reviewed and
versioned with the application code. Re-run the script after updating `wiki/`.
